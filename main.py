
from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw, conf
from datetime import datetime


def analyze_packet(packet):

    print("\n" + "=" * 50)
    print("             PACKET ANALYSIS")
    print("=" * 50)


    timestamp = datetime.fromtimestamp(
        float(packet.time)
    ).strftime("%Y-%m-%d %H:%M:%S")

    print("Timestamp:", timestamp)


    print("Packet Size:", len(packet), "bytes")

    if IP in packet:

        print("Source IP:", packet[IP].src)
        print("Destination IP:", packet[IP].dst)

  
        if TCP in packet:

            print("Protocol: TCP")
            print("Source Port:", packet[TCP].sport)
            print("Destination Port:", packet[TCP].dport)
            print("TCP Flags:", packet[TCP].flags)

        elif UDP in packet:

            print("Protocol: UDP")
            print("Source Port:", packet[UDP].sport)
            print("Destination Port:", packet[UDP].dport)


        elif ICMP in packet:

            print("Protocol: ICMP")
            print("ICMP Type:", packet[ICMP].type)
            print("ICMP Code:", packet[ICMP].code)

        else:
            print("Protocol: Other IP traffic")
            print("IP Protocol Number:", packet[IP].proto)

      
        if Raw in packet:
            print("Payload:", repr(packet[Raw].load[:50]))
        else:
            print("Payload: No Raw payload available")

    else:
        print("Packet Type: Non-IP packet")

    print("=" * 50)



interface = conf.ifaces.dev_from_index(4)

print("NETWORK PACKET ANALYZER STARTED")
print("Using interface:", interface)
print("Capturing 20 packets...")

sniff(
    iface=interface,
    count=20,
    timeout=30,
    prn=analyze_packet,
    store=False
)

print("\nPacket Capture completed Successful!")
