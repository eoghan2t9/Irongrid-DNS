package dnsserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"github.com/quic-go/quic-go"

	"github.com/eoghan2t9/Irongrid-DNS/internal/cert"
	"github.com/eoghan2t9/Irongrid-DNS/internal/dnswire"
)

// RFC 9462 §6.4: nothing under resolver.arpa may be forwarded.
func TestResolverArpaStaysLocal(t *testing.T) {
	h, hits := conformHandler(t)
	for _, name := range []string{"resolver.arpa.", "x.resolver.arpa."} {
		got := ask(h, conformQuery(t, name, dns.TypeA, false, nil))
		if got == nil || got.Rcode != dns.RcodeSuccess || len(got.Answer) != 0 {
			t.Errorf("%s: %v, want NODATA", name, got)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("resolver.arpa reached the upstream %d times", hits.Load())
	}
}

func postDoH(m *Manager, query []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(query))
	req.Header.Set("Content-Type", dnsMessageContentType)
	rec := httptest.NewRecorder()
	m.DoHHandler().ServeHTTP(rec, req)
	return rec
}

// RFC 8484 §5.1: freshness follows the smallest TTL; a message that gets no
// DNS reply is an HTTP error; 405 names the allowed methods (RFC 9110).
func TestDoHHTTPSemantics(t *testing.T) {
	h, _ := conformHandler(t)
	m := NewManager(h, nil)

	ok := postDoH(m, dnswire.Bytes(conformQuery(t, "fresh.example.", dns.TypeA, false, nil)))
	if got := ok.Header().Get("Cache-Control"); got != "private, max-age=300" {
		t.Errorf("answer Cache-Control = %q", got)
	}
	nx := postDoH(m, dnswire.Bytes(conformQuery(t, "nx.example.", dns.TypeA, false, nil)))
	if got := nx.Header().Get("Cache-Control"); got != "private, max-age=300" {
		t.Errorf("negative Cache-Control = %q", got)
	}
	response := conformQuery(t, "fresh.example.", dns.TypeA, false, func(q *dns.Msg) { q.Response = true })
	if rec := postDoH(m, dnswire.Bytes(response)); rec.Code != http.StatusBadRequest {
		t.Errorf("response packet: HTTP %d, want 400", rec.Code)
	}
	rec := httptest.NewRecorder()
	m.DoHHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/dns-query", nil))
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, POST" {
		t.Errorf("PUT: HTTP %d, Allow %q", rec.Code, rec.Header().Get("Allow"))
	}
}

// RFC 7830 §4 / RFC 8467 §4.1: a padded query gets a padded reply even with
// the padding setting off, sized to 468 octets including any cookie, and
// plain transports are never padded.
func TestPaddedQueryGetsPaddedReply(t *testing.T) {
	h, _ := conformHandler(t)
	h.SetPadding(false)
	h.Cookies.Store(true)
	query := func() *dns.Msg {
		return conformQuery(t, "pad.example.", dns.TypeA, true, func(q *dns.Msg) {
			q.Pseudo = []dns.RR{&dns.PADDING{Padding: "0000"}, &dns.COOKIE{Cookie: "0102030405060708"}}
		})
	}
	m := NewManager(h, nil)
	for range 2 { // cold, then cached
		if n := postDoH(m, dnswire.Bytes(query())).Body.Len(); n != 468 {
			t.Errorf("DoH reply is %d bytes, want 468", n)
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, rr := range ask(h, query()).Pseudo {
		if _, ok := rr.(*dns.PADDING); ok {
			t.Error("plain UDP reply was padded")
		}
	}
}

// RFC 9250: DoQ message IDs are zero and edns-tcp-keepalive is forbidden;
// breaking either closes the connection with DOQ_PROTOCOL_ERROR.
func TestDoQProtocolRules(t *testing.T) {
	h, _ := conformHandler(t)
	tlsConf, err := cert.LoadOrGenerate("", "", filepath.Join(t.TempDir(), "certs"), []string{"localhost"})
	if err != nil {
		t.Fatalf("tls: %v", err)
	}
	mgr := NewManager(h, tlsConf)
	if _, err := mgr.Start("", "", "", "", "", "127.0.0.1:0", "/dns-query"); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer mgr.Shutdown(t.Context())

	exchange := func(id uint16, edit func(*dns.Msg)) ([]byte, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		conn, err := quic.DialAddr(ctx, mgr.DoQAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"doq"}}, nil)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer func() { _ = conn.CloseWithError(0, "") }()
		stream, err := conn.OpenStreamSync(ctx)
		if err != nil {
			return nil, err
		}
		_ = stream.SetDeadline(time.Now().Add(3 * time.Second))
		q := conformQuery(t, "doq.example.", dns.TypeA, true, func(m *dns.Msg) {
			m.ID = id
			if edit != nil {
				edit(m)
			}
		})
		binary.BigEndian.PutUint16(dnswire.Bytes(q), id)
		if _, err := stream.Write(q.Data); err != nil {
			return nil, err
		}
		_ = stream.Close()
		return io.ReadAll(stream)
	}

	reply, err := exchange(0, nil)
	if err != nil || len(reply) < 14 || reply[2] != 0 || reply[3] != 0 {
		t.Fatalf("valid query: %x, %v", reply, err)
	}
	// The query carried no padding, yet DoQ replies are padded.
	if len(reply)-2 != 468 {
		t.Errorf("DoQ reply is %d bytes, want 468", len(reply)-2)
	}
	isProtocolError := func(err error) bool {
		var app *quic.ApplicationError
		return errors.As(err, &app) && app.ErrorCode == doqProtocolError
	}
	if _, err := exchange(0x1234, nil); !isProtocolError(err) {
		t.Errorf("non-zero ID: %v", err)
	}
	keepalive := func(m *dns.Msg) { m.Pseudo = []dns.RR{&dns.TCPKEEPALIVE{}} }
	if _, err := exchange(0, keepalive); !isProtocolError(err) {
		t.Errorf("tcp-keepalive: %v", err)
	}
}
