#include <stdint.h>
#include <stdio.h>
#include <arpa/inet.h>
#include <pcap.h>

struct libnet_ethernet_hdr {
    uint8_t  ether_dhost[6]; /* destination ethernet address */
    uint8_t  ether_shost[6]; /* source ethernet address */
    uint16_t ether_type;      /* protocol */
};

struct libnet_ipv4_hdr {
    uint8_t  ip_hl:4,        /* header length */
             ip_v:4;         /* version */
    uint8_t  ip_tos;         /* type of service */
    uint16_t ip_len;         /* total length */
    uint16_t ip_id;          /* identification */
    uint16_t ip_off;         /* fragment offset field */
    uint8_t  ip_ttl;         /* time to live */
    uint8_t  ip_p;           /* protocol (TCP->6)*/
    uint16_t ip_sum;         /* checksum */
    struct in_addr ip_src, ip_dst; /* source and dest address */
};

struct libnet_tcp_hdr {
    uint16_t th_sport;       /* source port */
    uint16_t th_dport;       /* destination port */
    uint32_t th_seq;         /* sequence number */
    uint32_t th_ack;         /* acknowledgement number */
    uint8_t  th_x2:4,        
             th_off:4;       /* data offset (TCP header size)) */
    uint8_t  th_flags;
    uint16_t th_win;         /* window */
    uint16_t th_sum;         /* checksum */
    uint16_t th_urp;         /* urgent pointer */
};

void usage() {
    printf("syntax: pcap-test <interface>\n");
    printf("sample: pcap-test wlan0\n");
}

int main(int argc, char* argv[]){
	if(argc != 2){
		usage();
		return -1;
	}

	char* dev = argv[1];
	char errbuf[PCAP_ERRBUF_SIZE];

	pcap_t* handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
   	if (handle == NULL) {
        	fprintf(stderr, "couldn't open device %s: %s\n", dev, errbuf);
        	return -1;
    	}

	while(true){
		struct pcap_pkthdr* header;
		const u_char* packet;

		int res = pcap_next_ex(handle, &header, &packet);
		if(res == 0) continue;
		if(res == -1 || res == -2) break;

		struct libnet_ethernet_hdr* eth_hdr = (struct libnet_ethernet_hdr*)packet;
		if(ntohs(eth_hdr->ether_type) != 0x0800) continue;

		struct libnet_ipv4_hdr* ip_hdr = (struct libnet_ipv4_hdr*)(packet + 14);
		if(ip_hdr->ip_p != 6) continue;

		int ip_hdr_len = ip_hdr->ip_hl *4;
		struct libnet_tcp_hdr* tcp_hdr = (struct libnet_tcp_hdr*)(packet + 14 + ip_hdr_len);

		printf("========================================\n");

		printf("Src MAC: %02x:%02x:%02x:%02x:%02x:%02x\n", eth_hdr->ether_shost[0], eth_hdr->ether_shost[1], eth_hdr->ether_shost[2], eth_hdr->ether_shost[3], eth_hdr->ether_shost[4], eth_hdr->ether_shost[5]);
       		printf("Dst MAC: %02x:%02x:%02x:%02x:%02x:%02x\n", eth_hdr->ether_shost[0], eth_hdr->ether_shost[1], eth_hdr->ether_shost[2], eth_hdr->ether_shost[3], eth_hdr->ether_shost[4], eth_hdr->ether_shost[5]);

		printf("Src IP: %s\n", inet_ntoa(ip_hdr->ip_src));
        	printf("Dst IP: %s\n", inet_ntoa(ip_hdr->ip_dst));

		printf("Src Port: %d\n", ntohs(tcp_hdr->th_sport));
      		printf("Dst Port: %d\n", ntohs(tcp_hdr->th_dport));

		int tcp_hdr_len = tcp_hdr->th_off * 4;
       		const uint8_t* payload = packet + 14 + ip_hdr_len + tcp_hdr_len;
  		int payload_len = header->caplen - (14 + ip_hdr_len + tcp_hdr_len);

		printf("Payload(Hex): ");
		int print_len = (payload_len > 20) ? 20 : payload_len;
		if(print_len <= 0){
			printf("No Data\n");
		}else{
			for(int i = 0; i < print_len; i++){
				printf("%02x ", payload[i]);
			}
			printf("\n");
		}
	}
	pcap_close(handle);
	return 0;
}	
