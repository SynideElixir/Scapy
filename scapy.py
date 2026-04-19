# 1) Ethernet + IP Frame (Q1b)
from scapy.all import *
packet = IP() / TCP()
e_pack = Ether() / packet
e_pack.show()

# 2) Sniff 10 Packets (Q2b)
from scapy.all import *
packets = sniff(count=10)
packets.summary()
print(packets[0].show())
print(packets[1].show())

# 3) Traceroute (Q3a, Q12a)
from scapy.all import *
result, unanswered = traceroute(
    ["www.example.com", "www.google.com"],
    maxttl=20
)
result.show()

# 4) ARP Network Scanner (Q4a, Q11a)
import scapy.all as scapy
request = scapy.ARP()
request.pdst = "192.168.5.13/24"   # change to your subnet
broadcast = scapy.Ether()
broadcast.dst = "ff:ff:ff:ff:ff:ff"
request_broadcast = broadcast / request
clients = scapy.srp(request_broadcast, timeout=1)[0]
for element in clients:
    print(element[1].psrc + " - " + element[1].hwsrc)

# 5) Send ICMP Packet to 8.8.8.8 (Q7a)
from scapy.all import *
packet = IP(dst="8.8.8.8") / ICMP()
send(packet)

# 6) TCP SYN Port Scan (Q8a)
from scapy.all import *
target = "www.example.com"
for port in range(20, 25):
    packet = IP(dst=target) / TCP(dport=port, flags="S")
    response = sr1(packet, timeout=1, verbose=0)
    if response:
        print("Port", port, "is open")

# 7) ICMP Network Monitor with Callback (Q10a)
from scapy.all import *
def callback(packet):
    if packet.haslayer(ICMP):
        print("ICMP Packet Detected")
        packet.show()
sniff(filter="icmp", prn=callback, count=10)

# 8) DNS Query (scapy_DNS)
from scapy.all import *
packet = IP(dst="8.8.8.8") / UDP(sport=RandShort(), dport=53) / DNS(rd=1, qd=DNSQR(qname="www.example.com"))
response = sr1(packet, verbose=0, timeout=3)
if response and response.haslayer(DNS):
    print(response[DNS].summary())
else:
    print("No DNS response received (timeout).")
