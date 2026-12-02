package tf_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	tf "github.com/sagernet/sing-box/common/tlsfragment"

	"github.com/stretchr/testify/require"
)

type writeRecorder struct {
	net.Conn
	access sync.Mutex
	writes [][]byte
}

func (r *writeRecorder) Write(b []byte) (int, error) {
	r.access.Lock()
	r.writes = append(r.writes, append([]byte(nil), b...))
	r.access.Unlock()
	return r.Conn.Write(b)
}

func selfSignedCertificate(t *testing.T, serverName string) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: serverName},
		DNSNames:     []string{serverName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// The server only accepts P-256, so the X25519 key share gets a HelloRetryRequest
// and the client sends a second ClientHello.
func TestTLSFragmentAfterHelloRetryRequest(t *testing.T) {
	t.Parallel()
	const serverName = "www.example.com"
	for _, mode := range []struct {
		name        string
		splitPacket bool
		splitRecord bool
	}{
		{"packet", true, false},
		{"record", false, true},
		{"both", true, true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			t.Parallel()
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer listener.Close()
			serverDone := make(chan error, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					serverDone <- err
					return
				}
				serverConn := tls.Server(conn, &tls.Config{
					Certificates:     []tls.Certificate{selfSignedCertificate(t, serverName)},
					CurvePreferences: []tls.CurveID{tls.CurveP256},
					MinVersion:       tls.VersionTLS13,
				})
				err = serverConn.Handshake()
				if err == nil {
					_, err = serverConn.Write([]byte("ok"))
				}
				serverDone <- err
				serverConn.Close()
			}()
			tcpConn, err := net.Dial("tcp", listener.Addr().String())
			require.NoError(t, err)
			recorder := &writeRecorder{Conn: tcpConn}
			fragmentConn := tf.NewConn(recorder, context.Background(), mode.splitPacket, mode.splitRecord, time.Millisecond)
			tlsConn := tls.Client(fragmentConn, &tls.Config{
				ServerName:         serverName,
				InsecureSkipVerify: true,
				CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256},
				MinVersion:         tls.VersionTLS13,
			})
			require.NoError(t, tlsConn.Handshake())
			response := make([]byte, 2)
			_, err = tlsConn.Read(response)
			require.NoError(t, err)
			require.Equal(t, "ok", string(response))
			tlsConn.Close()
			require.NoError(t, <-serverDone)
			require.True(t, fragmentConn.WriterReplaceable())

			// the first write (or first record) of each ClientHello must not contain the whole name
			var clientHellos int
			for _, write := range recorder.writes {
				if len(write) < 6 || write[0] != 0x16 || write[5] != 0x01 {
					continue
				}
				clientHellos++
				firstPiece := write
				if mode.splitRecord {
					firstPiece = write[5 : 5+(int(write[3])<<8|int(write[4]))]
				}
				require.False(t, bytes.Contains(firstPiece, []byte(serverName)), "ClientHello %d not fragmented", clientHellos)
			}
			require.Equal(t, 2, clientHellos)
		})
	}
}

type discardConn struct{ net.Conn }

func (discardConn) Write(b []byte) (int, error) { return len(b), nil }

func TestTLSFragmentStopsAfterHandshake(t *testing.T) {
	t.Parallel()
	fragmentConn := tf.NewConn(discardConn{}, context.Background(), false, true, 0)
	_, err := fragmentConn.Write([]byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01})
	require.NoError(t, err)
	require.False(t, fragmentConn.WriterReplaceable())
	_, err = fragmentConn.Write([]byte{0x17, 0x03, 0x03, 0x00, 0x01, 0x00})
	require.NoError(t, err)
	require.True(t, fragmentConn.WriterReplaceable())
}
