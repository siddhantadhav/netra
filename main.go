package main

import (
	"fmt"
	"log"
	"sync"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

type layerHandler func(gopacket.Layer)

var layerHandlers = map[gopacket.LayerType]layerHandler{
	layers.LayerTypeIPv4: func(l gopacket.Layer) {
		ip, _ := l.(*layers.IPv4)
		fmt.Printf("  IPv4: %s → %s | Protocol: %s\n", ip.SrcIP, ip.DstIP, ip.Protocol)
	},
	layers.LayerTypeIPv6: func(l gopacket.Layer) {
		ip6, _ := l.(*layers.IPv6)
		fmt.Printf("  IPv6: %s → %s | Protocol: %s\n", ip6.SrcIP, ip6.DstIP, ip6.NextHeader)
	},
	layers.LayerTypeTCP: func(l gopacket.Layer) {
		tcp, _ := l.(*layers.TCP)
		fmt.Printf("  TCP:  %d → %d\n", tcp.SrcPort, tcp.DstPort)
	},
	layers.LayerTypeUDP: func(l gopacket.Layer) {
		udp, _ := l.(*layers.UDP)
		fmt.Printf("  UDP:  %d → %d\n", udp.SrcPort, udp.DstPort)
	},
	layers.LayerTypeICMPv4: func(l gopacket.Layer) {
		icmp, _ := l.(*layers.ICMPv4)
		fmt.Printf("  ICMP: Type=%d Code=%d\n", icmp.TypeCode.Type(), icmp.TypeCode.Code())
	},
	layers.LayerTypeDNS: func(l gopacket.Layer) {
		dns, _ := l.(*layers.DNS)
		for _, q := range dns.Questions {
			fmt.Printf("  DNS:  %s\n", string(q.Name))
		}
	},
}

func captureOnInterface(device pcap.Interface, packets chan<- gopacket.Packet, wg *sync.WaitGroup) {
	defer wg.Done()
	handle, err := pcap.OpenLive(device.Name, 1600, true, pcap.BlockForever)
	if err != nil {
		return
	}
	defer handle.Close()
	fmt.Printf("Capturing on: %s\n", device.Name)
	src := gopacket.NewPacketSource(handle, handle.LinkType())
	for packet := range src.Packets() {
		packets <- packet
	}
}

func handlePacket(packet gopacket.Packet) {
	if packet.NetworkLayer() == nil {
		return
	}
	fmt.Printf("[%s]\n", packet.Metadata().Timestamp.Format("15:04:05"))
	for _, layer := range packet.Layers() {
		if handler, ok := layerHandlers[layer.LayerType()]; ok {
			handler(layer)
		}
	}
}

func main() {
	devices, err := pcap.FindAllDevs()
	if err != nil {
		log.Fatal(err)
	}

	packets := make(chan gopacket.Packet, 1000)
	var wg sync.WaitGroup

	for _, device := range devices {
		wg.Add(1)
		go captureOnInterface(device, packets, &wg)
	}

	go func() {
		wg.Wait()
		close(packets)
	}()

	for packet := range packets {
		handlePacket(packet)
	}
}
