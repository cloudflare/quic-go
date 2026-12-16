package self_test

import (
	"context"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/testutils/simnet"

	"github.com/stretchr/testify/require"
)

func TestBBR3BulkTransfer(t *testing.T) {
	const (
		bandwidth = 10_000_000 // bits per second
		rtt       = 40 * time.Millisecond
		size      = 5 << 20
	)

	var throughput float64
	var stats quic.ConnectionStats

	synctest.Test(t, func(t *testing.T) {
		n := &simnet.Simnet{Router: &simnet.PerfectRouter{}}
		defer n.Close()
		clientConn := n.NewEndpoint(
			&net.UDPAddr{IP: net.ParseIP("1.0.0.1"), Port: 9001},
			simnet.NodeBiDiLinkSettings{
				Latency: rtt / 2,
				Uplink:  simnet.LinkSettings{Bandwidth: bandwidth},
			},
		)
		defer clientConn.Close()
		serverConn := n.NewEndpoint(
			&net.UDPAddr{IP: net.ParseIP("1.0.0.2"), Port: 9002},
			simnet.NodeBiDiLinkSettings{Latency: rtt / 2},
		)
		defer serverConn.Close()

		ln, err := quic.Listen(serverConn, getTLSConfig(), getQuicConfig(&quic.Config{EnableBBR3: true}))
		require.NoError(t, err)
		defer ln.Close()

		conn, err := quic.Dial(context.Background(), clientConn, ln.Addr(), getTLSClientConfig(), getQuicConfig(&quic.Config{EnableBBR3: true}))
		require.NoError(t, err)
		defer conn.CloseWithError(0, "")
		sconn, err := ln.Accept(context.Background())
		require.NoError(t, err)

		start := time.Now()
		errChan := make(chan error, 1)
		go func() {
			str, err := conn.OpenUniStream()
			if err != nil {
				errChan <- err
				return
			}
			if _, err := str.Write(make([]byte, size)); err != nil {
				errChan <- err
				return
			}
			errChan <- str.Close()
		}()
		str, err := sconn.AcceptUniStream(context.Background())
		require.NoError(t, err)
		received, err := io.Copy(io.Discard, str)
		require.NoError(t, err)
		require.Equal(t, int64(size), received)
		require.NoError(t, <-errChan)

		throughput = float64(size*8) / time.Since(start).Seconds()
		stats = conn.ConnectionStats()
	})

	t.Logf("BBRv3: %.2f Mbit/s, %d packets lost, smoothed RTT %s",
		throughput/1e6, stats.PacketsLost, stats.SmoothedRTT)
	require.Greater(t, throughput, 0.85*bandwidth)
	require.Less(t, throughput, 1.1*bandwidth)
}
