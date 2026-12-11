package mobile

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"time"

	socks5proxy "github.com/shikanon/socks5proxy"
	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/adapter"
	"github.com/xjasonlyu/tun2socks/v2/core/device"
	"github.com/xjasonlyu/tun2socks/v2/core/device/fdbased"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const proxyDNS = "192.0.2.53"
const proxyMTU = 1500
const cloudflareDNS = "https://1.1.1.1/dns-query"

type LegacyProxy struct {
	ctx      context.Context
	cancel   context.CancelFunc
	upstream func(context.Context, string) (net.Conn, error)
	dns      *http.Client
	mu       sync.Mutex
	netstack *stack.Stack
	device   device.Device
	slots    chan struct{}
}

func NewLegacyProxy(server, password, obfs string, protector SocketProtector) (*LegacyProxy, error) {
	if protector == nil {
		return nil, errors.New("VPN 需要套接字保护")
	}
	dialer := &net.Dialer{
		Control: func(_, _ string, raw syscall.RawConn) error {
			var protected bool
			err := raw.Control(func(fd uintptr) { protected = protector.ProtectSocket(int(fd)) })
			if err != nil {
				return err
			}
			if !protected {
				return errors.New("无法保护代理连接")
			}
			return nil
		},
	}
	upstream, err := socks5proxy.NewProxyDialer(server, obfs, password, socks5proxy.ProxyOptions{
		UpstreamDialContext: dialer.DialContext,
	})
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			return upstream(ctx, address)
		},
		ForceAttemptHTTP2:   true,
		IdleConnTimeout:     30 * time.Second,
		MaxIdleConnsPerHost: 4,
		TLSHandshakeTimeout: 8 * time.Second,
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &LegacyProxy{
		ctx: ctx, cancel: cancel, upstream: upstream, slots: make(chan struct{}, 256),
		dns: &http.Client{
			Transport: transport, Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (p *LegacyProxy) Check() error {
	// example.com A query. A complete HTTPS response tests the configured
	// password, proxy egress, and the DNS path used by Android.
	query := []byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	response, err := p.lookup(query)
	if err == nil && (response[3]&15 != 0 || binary.BigEndian.Uint16(response[6:8]) == 0) {
		err = errors.New("DNS 返回了无效结果")
	}
	return err
}

func (p *LegacyProxy) lookup(query []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(p.ctx, http.MethodPost, cloudflareDNS, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	response, err := p.dns.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DNS HTTP %d", response.StatusCode)
	}
	packet, err := io.ReadAll(io.LimitReader(response.Body, 65536))
	if err != nil {
		return nil, err
	}
	if len(query) < 12 || len(packet) < 12 || len(packet) > 65535 || !bytes.Equal(packet[:2], query[:2]) {
		return nil, errors.New("DNS 返回了无效数据包")
	}
	return packet, nil
}

// Start duplicates the TUN descriptor. Android keeps ownership of the original.
func (p *LegacyProxy) Start(fd int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.device != nil || p.ctx.Err() != nil {
		return errors.New("代理已经启动或关闭")
	}
	dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return err
	}
	dev, err := fdbased.Open(strconv.Itoa(dup), proxyMTU, 0)
	if err != nil {
		unix.Close(dup)
		return err
	}
	network, err := core.CreateStack(&core.Config{LinkEndpoint: dev, TransportHandler: proxyTransport{p}})
	if err != nil {
		dev.Close()
		return err
	}
	p.installDNSForwarder(network)
	p.netstack, p.device = network, dev
	return nil
}

func (p *LegacyProxy) serve(conn net.Conn, run func()) {
	select {
	case p.slots <- struct{}{}:
		go func() {
			defer func() { <-p.slots }()
			defer conn.Close()
			stop := context.AfterFunc(p.ctx, func() { conn.Close() })
			defer stop()
			run()
		}()
	default:
		conn.Close()
	}
}

type proxyTransport struct{ proxy *LegacyProxy }

func (t proxyTransport) HandleTCP(conn adapter.TCPConn) {
	p := t.proxy
	id := conn.ID()
	host := id.LocalAddress.String()
	p.serve(conn, func() {
		if host == proxyDNS && id.LocalPort == 53 {
			p.dnsTCP(conn)
			return
		}
		address, err := netip.ParseAddr(host)
		if err != nil || !address.IsGlobalUnicast() || address.IsPrivate() || host == proxyDNS ||
			netip.MustParsePrefix("100.64.0.0/10").Contains(address) {
			return
		}
		upstream, err := p.upstream(p.ctx, net.JoinHostPort(host, strconv.Itoa(int(id.LocalPort))))
		if err != nil {
			return
		}
		defer upstream.Close()
		stop := context.AfterFunc(p.ctx, func() { upstream.Close() })
		defer stop()
		finished := make(chan struct{})
		go func() {
			proxyCopy(upstream, conn)
			close(finished)
		}()
		proxyCopy(conn, upstream)
		<-finished
	})
}

func proxyCopy(target, source net.Conn) {
	if _, err := io.Copy(target, source); err != nil {
		target.Close()
		source.Close()
	} else if half, ok := target.(interface{ CloseWrite() error }); ok {
		half.CloseWrite()
	} else {
		target.Close()
	}
}

// Only DNS can use UDP in proxy mode. Let netstack answer other UDP with
// ICMP Port Unreachable so QUIC clients can promptly retry over TCP.
func (p *LegacyProxy) installDNSForwarder(network *stack.Stack) {
	dns := udp.NewForwarder(network, func(request *udp.ForwarderRequest) bool {
		var queue waiter.Queue
		endpoint, err := request.CreateEndpoint(&queue)
		if err != nil {
			return false
		}
		p.serveDNSUDP(gonet.NewUDPConn(&queue, endpoint))
		return true
	})
	network.SetTransportProtocolHandler(udp.ProtocolNumber, func(id stack.TransportEndpointID, packet *stack.PacketBuffer) bool {
		return isProxyDNS(id) && dns.HandlePacket(id, packet)
	})
}

func isProxyDNS(id stack.TransportEndpointID) bool {
	return id.LocalPort == 53 && id.LocalAddress.String() == proxyDNS
}

func (t proxyTransport) HandleUDP(conn adapter.UDPConn) {
	if !isProxyDNS(conn.ID()) {
		conn.Close()
		return
	}
	t.proxy.serveDNSUDP(conn)
}

func (p *LegacyProxy) serveDNSUDP(conn net.Conn) {

	p.serve(conn, func() {
		query := make([]byte, 4096)
		for p.ctx.Err() == nil {
			conn.SetReadDeadline(time.Now().Add(15 * time.Second))
			n, err := conn.Read(query)
			if err != nil {
				return
			}
			response, err := p.lookup(query[:n])
			if err == nil {
				if len(response) > 1232 {
					// Ask the resolver to retry over TCP for large replies.
					response = append([]byte(nil), query[:n]...)
					response[2] |= 0x82
					for i := 6; i < 12; i++ {
						response[i] = 0
					}
				}
				_, _ = conn.Write(response)
			}
		}
	})
}

func (p *LegacyProxy) dnsTCP(conn net.Conn) {
	var size [2]byte
	for p.ctx.Err() == nil {
		conn.SetDeadline(time.Now().Add(15 * time.Second))
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return
		}
		query := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		response, err := p.lookup(query)
		if err != nil {
			return
		}
		binary.BigEndian.PutUint16(size[:], uint16(len(response)))
		if _, err := conn.Write(append(size[:], response...)); err != nil {
			return
		}
	}
}

func (p *LegacyProxy) Close() {
	p.cancel()
	p.dns.CloseIdleConnections()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.netstack != nil {
		p.device.Close()
		p.netstack.Close()
		p.netstack.Wait()
		p.netstack, p.device = nil, nil
	}
}
