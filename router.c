#include <arpa/inet.h>
#include <string.h>
#include "protocols.h"
#include "queue.h"
#include "lib.h"

#define ETHERTYPE_IP 0x0800
#define ETHERTYPE_ARP 0x0806

#define ICMP_REPLY 0
#define ARP_REQUEST 1
#define ARP_REPLY 2

#define ETH_SIZE sizeof(struct ether_hdr)
#define IP_SIZE sizeof(struct ip_hdr)
#define ARP_SIZE sizeof(struct arp_hdr)
#define ICMP_SIZE sizeof(struct icmp_hdr)

const uint8_t broadcast_mac[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

// Trie node structure
typedef struct trie_node {
	struct trie_node *left;
	struct trie_node *right;
	struct route_table_entry *route;
} trie_node_t;

// Packet data node for the packet queue
typedef struct packet_data_entry {
	char buf[MAX_PACKET_LEN];
	size_t len;
	size_t interface;
	struct route_table_entry *best;
} packet_data_entry_t;

// Insert a routing table entry into the routing trie
void insert_route(trie_node_t *root, struct route_table_entry *entry) {
	trie_node_t *node = root;

	uint32_t prefix = entry->prefix;
	uint32_t mask = entry->mask;

	while (mask & 1) {
		int bit = prefix & 1;

		if (bit == 0) {
			if (!node->left) node->left = calloc(1, sizeof(trie_node_t));
			node = node->left;
		} else {
			if (!node->right) node->right = calloc(1, sizeof(trie_node_t));
			node = node->right;
		}

		prefix >>= 1;
		mask >>= 1;
	}

	node->route = entry;
}

// Search the best routing table entry for a specific IP address
struct route_table_entry *search_trie(trie_node_t *root, uint32_t ip) {
	trie_node_t *node = root;
	struct route_table_entry *best_match = NULL;

	for (int i = 0; i < 32; i++) {
		if (node->route)
			best_match = node->route;

		int bit = (ip >> i) & 1;
		node = (bit == 0) ? node->left : node->right;

		if (!node)
			break;
	}

	return best_match;
}

// Create the ICMP header based on the type
void prepare_and_send_icmp_reply(char *buf, int len, size_t interface, uint8_t type, uint8_t code) {
	struct ether_hdr *ether_header = (struct ether_hdr *)buf;
	struct ip_hdr *ip_header = (struct ip_hdr *)(buf + ETH_SIZE);
	struct icmp_hdr *icmp_header = (struct icmp_hdr *)(buf + ETH_SIZE + IP_SIZE);

	// Update the ICMP header
	icmp_header->mtype = type;
	icmp_header->mcode = code;
	icmp_header->check = 0;

	// Choose the apropriate ICMP reply structure
	if (type == ICMP_REPLY) {
		icmp_header->check = htons(checksum((uint16_t *)icmp_header, len - ETH_SIZE - IP_SIZE));
	} else {
		// Copy the IPv4 header and 64 bits of ICMP datagram after the new ICMP header
		memmove((char *)icmp_header + ICMP_SIZE, (char *)ip_header, IP_SIZE + 8);

		icmp_header->check = htons(checksum((uint16_t *)icmp_header, ICMP_SIZE + IP_SIZE + 8));

		ip_header->proto = 1;
		ip_header->tot_len = htons(IP_SIZE + ICMP_SIZE + IP_SIZE + 8);
		len = ETH_SIZE + IP_SIZE + ICMP_SIZE + IP_SIZE + 8;
	}

	// Update the IPv4 header information
	uint32_t temp_dest = ip_header->dest_addr;
	ip_header->dest_addr = ip_header->source_addr;
	ip_header->source_addr = temp_dest;

	ip_header->checksum = 0;
	ip_header->checksum = htons(checksum((uint16_t *)ip_header, IP_SIZE));

	// Update the Ethernet header information
	uint8_t temp_dhost[6];
	memcpy(temp_dhost, ether_header->ethr_dhost, 6);
	memcpy(ether_header->ethr_dhost, ether_header->ethr_shost, 6);
	memcpy(ether_header->ethr_shost, temp_dhost, 6);

	send_to_link(len, buf, interface);
}

// Create the ARP request to retrieve the MAC address of the next hop
void prepare_and_send_arp_request(struct route_table_entry *best_route) {
	char arp_request[MAX_PACKET_LEN] = {0};

	struct ether_hdr *ether_header = (struct ether_hdr *)arp_request;
	struct arp_hdr *arp_header = (struct arp_hdr *)(arp_request + ETH_SIZE);

	// Fill the Ethernet header information
	ether_header->ethr_type = htons(ETHERTYPE_ARP);
	get_interface_mac(best_route->interface, ether_header->ethr_shost);
	memcpy(ether_header->ethr_dhost, broadcast_mac, 6);

	// Fill the ARP header information
	arp_header->hw_type = htons(1);
	arp_header->proto_type = htons(ETHERTYPE_IP);
	arp_header->hw_len = 6;
	arp_header->proto_len = 4;
	arp_header->opcode = htons(1);
	get_interface_mac(best_route->interface, arp_header->shwa);
	inet_pton(AF_INET, get_interface_ip(best_route->interface), &arp_header->sprotoa);
	arp_header->tprotoa = best_route->next_hop;

	send_to_link(ETH_SIZE + ARP_SIZE, arp_request, best_route->interface);
}

int main(int argc, char *argv[])
{
	char buf[MAX_PACKET_LEN];

	// Do not modify this line
	init(argv + 2, argc - 2);

	// Initialize and fill the routing trie
	struct route_table_entry *rtable = malloc(sizeof(struct route_table_entry) * 100000);
	int rtable_size = read_rtable(argv[1], rtable);

	trie_node_t *route_trie = calloc(1, sizeof(trie_node_t));

	for (int i = 0; i < rtable_size; i++) {
		insert_route(route_trie, &rtable[i]);
	}

	// Initialize the arp cache and packet queue
	struct arp_table_entry *arp_cache = malloc(10 * sizeof(struct arp_table_entry));
	int arp_cache_size = 0;

	queue packet_queue = create_queue();

	while (1) {

		size_t interface;
		size_t len;

		interface = recv_from_any_link(buf, &len);
		DIE(interface < 0, "recv_from_any_links");

		if (len < ETH_SIZE)
			continue;

		struct ether_hdr *ether_header = (struct ether_hdr *)buf;

		uint8_t interface_mac[6];
		get_interface_mac(interface, interface_mac);

		uint32_t interface_ip;
		inet_pton(AF_INET, get_interface_ip(interface), &interface_ip);

		// Check if the packet was sent to this router or to a broadcast MAC address
		if (memcmp(ether_header->ethr_dhost, interface_mac, 6) != 0 &&
			memcmp(ether_header->ethr_dhost, broadcast_mac, 6) != 0)
			continue;

		// Identify and execute the request based on the protocol type
		if (ntohs(ether_header->ethr_type) == ETHERTYPE_IP) {

			if (len < ETH_SIZE + IP_SIZE)
				continue;

			struct ip_hdr *ip_header = (struct ip_hdr *)(buf + ETH_SIZE);

			// Check if the router is the destination of the packet
			if (ip_header->dest_addr == interface_ip) {
				// Send ICMP Echo reply
				prepare_and_send_icmp_reply(buf, len, interface, 0, 0);
				continue;
			}
			
			// Validate the checksum
			uint16_t old_checksum = ntohs(ip_header->checksum);
			ip_header->checksum	= 0;

			if (old_checksum != checksum((uint16_t *)ip_header, IP_SIZE))
				continue;

			// Verify and update the TTL
			if (ip_header->ttl <= 1) {
				// Send ICMP Time To Live Exceeded
				prepare_and_send_icmp_reply(buf, len, interface, 11, 0);
				continue;
			}

			ip_header->ttl--;

			// Search the routing table for the best next hop
			struct route_table_entry *best_route = search_trie(route_trie, ip_header->dest_addr);

			if (!best_route) {
				// Send ICMP Destination Unreachable
				prepare_and_send_icmp_reply(buf, len, interface, 3, 0);
				continue;
			}
				
			// Search next hop's MAC address in the ARP cache
			uint8_t next_hop_mac[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

			for (int i = 0; i < arp_cache_size; i++) {
				if (best_route->next_hop == arp_cache[i].ip) {
					memcpy(next_hop_mac, arp_cache[i].mac, 6);
					break;
				}
			}

			// Next hop's MAC address not found in the ARP cache
			if (memcmp(next_hop_mac, broadcast_mac, 6) == 0) {
				// Save and enqueue the current packet data
				packet_data_entry_t *data = malloc(sizeof(packet_data_entry_t));

				memcpy(data->buf, buf, len);
				data->len = len;
				data->interface = interface;
				data->best = best_route;

				queue_enq(packet_queue, data);

				// Send the ARP request
				prepare_and_send_arp_request(best_route);
				continue;
			}

			// Update the checksum
			uint16_t new_checksum = checksum((uint16_t *)ip_header, IP_SIZE);
			ip_header->checksum = htons(new_checksum);

			// Set the new source and destination MAC addresses
			get_interface_mac(best_route->interface, ether_header->ethr_shost);
			memcpy(ether_header->ethr_dhost, next_hop_mac, 6);

			// Forward the packet to the next address
			send_to_link(len, buf, best_route->interface);

		} else if (ntohs(ether_header->ethr_type) == ETHERTYPE_ARP) {

			struct arp_hdr *arp_header = (struct arp_hdr *)(buf + ETH_SIZE);

			if (len < ETH_SIZE + ARP_SIZE)
				continue;

			// Identify and execute the request based on the ARP header type
			if (ntohs(arp_header->opcode) == ARP_REQUEST && arp_header->tprotoa == interface_ip) {
				// Update the ARP header information
				arp_header->opcode = htons(2);

				arp_header->tprotoa = arp_header->sprotoa;
				memcpy(arp_header->thwa, arp_header->shwa, 6);

				arp_header->sprotoa = interface_ip;
				memcpy(arp_header->shwa, interface_mac, 6);

				memcpy(ether_header->ethr_dhost, ether_header->ethr_shost, 6);
				memcpy(ether_header->ethr_shost, interface_mac, 6);
				
				// Send the ARP reply
				send_to_link(len, buf, interface);

			} else if (ntohs(arp_header->opcode) == ARP_REPLY && arp_header->tprotoa == interface_ip) {
				// Save the ARP reply information into the ARP cache
				arp_cache[arp_cache_size].ip = arp_header->sprotoa;
				memcpy(arp_cache[arp_cache_size].mac, arp_header->shwa, 6);
				arp_cache_size++;

				// Pop packets from the queue if the required IP has been saved in the ARP cache
				while (!queue_empty(packet_queue)) {
					packet_data_entry_t *data = queue_deq(packet_queue);
					uint8_t next_hop_mac[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

					for (int i = 0; i < arp_cache_size; i++) {
						if (data->best->next_hop == arp_cache[i].ip) {
							memcpy(next_hop_mac, arp_cache[i].mac, 6);
							break;
						}
					}
					
					// IP and MAC address found in the ARP cache
					if (memcmp(next_hop_mac, broadcast_mac, 6) != 0) {
						struct ether_hdr *data_ether_header = (struct ether_hdr *)(data->buf);
						struct ip_hdr *data_ip_header = (struct ip_hdr *)(data->buf + ETH_SIZE);

						// Update the checksum
						uint16_t new_checksum = checksum((uint16_t *)data_ip_header, IP_SIZE);
						data_ip_header->checksum = htons(new_checksum);

						// Set the new source and destination mac addresses
						get_interface_mac(data->best->interface, data_ether_header->ethr_shost);
						memcpy(data_ether_header->ethr_dhost, next_hop_mac, 6);

						// Forward the packet to the next address
						send_to_link(data->len, data->buf, data->best->interface);
						continue;
					}

					// IP and MAC address not found in the ARP cache, enque the packet back into the queue
					queue_enq(packet_queue, data);
					break;
				}
			}
		}
	}

	free(rtable);
}

