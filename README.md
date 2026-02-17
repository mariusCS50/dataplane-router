# Dataplane Router

A software router implementation written in C for a university assignment in Computer Networks. This project implements core IP routing functionality, including routing table lookup with trie-based optimization, ARP protocol handling, ICMP error messages, and packet forwarding with TTL management.

## Features

### Routing
- **Trie-based Routing Table**: Efficient longest prefix matching using a binary trie data structure for O(32) lookup time
- **Dynamic Route Lookup**: Searches routing table entries to determine the next hop for destination IP addresses
- **TTL Management**: Decrements and validates TTL field, sending ICMP Time Exceeded messages when TTL ≤ 1

### ARP Protocol
- **ARP Request/Reply Handling**: Processes incoming ARP requests and responds with router's MAC address
- **ARP Cache**: Maintains a cache of IP-to-MAC address mappings for known next hops
- **Packet Queueing**: Queues packets waiting for ARP resolution; automatically forwards them once MAC addresses are resolved

### ICMP Protocol
- **Echo Reply**: Responds to ICMP Echo Requests (ping) destined for the router
- **Destination Unreachable**: Sends ICMP error when no route exists for a destination
- **Time Exceeded**: Sends ICMP error when TTL expires during forwarding
- **Proper ICMP Format**: Includes original IP header and 64 bits of data in error messages per RFC 792

### Packet Processing
- **MAC Address Validation**: Filters packets not destined for the router (unicast) or broadcast
- **Checksum Validation**: Verifies IPv4 header checksums before processing
- **Multi-interface Support**: Receives packets from multiple interfaces and forwards to appropriate outgoing interface
- **Header Rewriting**: Correctly updates source/destination MAC addresses for forwarded packets

## Building the Project

A Makefile is provided for building the executable.

To build the router:

```sh
make
```

This compiles the router sources (router.c, queue.c, list.c, lib.c) into the `router` executable.

To clean build artifacts:

```sh
make clean
```

## Usage

The router requires a routing table file and interface names as arguments:

```sh
./router <routing_table_file> <interface1> <interface2> [interface3...]
```

### Example

```sh
./router rtable0.txt rr-0-1 r-0 r-1
```

This starts the router with:
- Routing table loaded from `rtable0.txt`
- Three network interfaces: `rr-0-1`, `r-0`, and `r-1`

The router then enters an infinite loop, receiving packets from any interface and processing them according to the routing table and protocol rules.

## Routing Table Format

The routing table file contains one entry per line with the following format:

```
<destination_prefix> <next_hop_ip> <subnet_mask> <output_interface>
```

Example:
```
192.168.1.0 10.0.0.1 255.255.255.0 0
10.0.0.0 10.0.0.2 255.255.0.0 1
```

## Implementation Details

### Data Structures

- **Trie Node** (`trie_node_t`): Binary tree node for prefix matching with optional route entry
- **Packet Data Entry** (`packet_data_entry_t`): Stores packet information while waiting for ARP resolution
- **ARP Cache**: Array-based cache storing IP-to-MAC mappings
- **Packet Queue**: Linked-list based queue for packets awaiting ARP replies

### Key Functions

- `insert_route()`: Inserts a routing table entry into the trie
- `search_trie()`: Performs longest prefix matching on destination IP
- `prepare_and_send_icmp_reply()`: Constructs and sends ICMP messages
- `prepare_and_send_arp_request()`: Constructs and sends ARP requests
- `checksum()`: Computes IPv4 and ICMP checksums per RFC standards
- `read_rtable()`: Parses routing table from file

### Protocol Support

- **Ethernet**: MAC address handling and frame forwarding
- **IPv4**: Header parsing, TTL validation, checksum computation
- **ARP**: Request/reply processing with caching
- **ICMP**: Echo, Destination Unreachable, and Time Exceeded messages

## Project Structure

```
.
├── Makefile                 # Build configuration
├── router.c                 # Main router implementation
├── include/
│   ├── lib.h               # Library declarations and structures
│   ├── protocols.h         # Protocol header definitions (Ethernet, IP, ARP, ICMP)
│   ├── queue.h             # Queue interface
│   └── list.h              # Linked list interface
└── lib/
    ├── lib.c               # Utility functions (checksum, ARP parsing, routing table loading)
    ├── queue.c             # Queue implementation
    └── list.c              # Linked list implementation
```

## Technical Notes

- The router operates in promiscuous mode, receiving all packets on configured interfaces
- Packet forwarding preserves original TTL unless it needs to be decremented
- ARP requests are sent to broadcast MAC address (`ff:ff:ff:ff:ff:ff`) for unknown next hops
- The trie structure provides efficient O(32) lookup time regardless of routing table size
- Memory is statically allocated for the routing table (100,000 entries) and ARP cache (10 entries)
- Checksum computation follows RFC 791 (IPv4) and RFC 792 (ICMP) standards