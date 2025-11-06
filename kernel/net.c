#include "net.h"

#include <fcntl.h>

#include "defs.h"
#include "file.h"
#include "fs.h"
#include "memlayout.h"
#include "param.h"
#include "proc.h"
#include "riscv.h"
#include "sleeplock.h"
#include "spinlock.h"
#include "types.h"

// xv6's ethernet and IP addresses
static uint8 local_mac[ETHADDR_LEN] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};
static uint32 local_ip = MAKE_IP_ADDR(10, 0, 2, 15);

// qemu host's ethernet address.
static uint8 host_mac[ETHADDR_LEN] = {0x52, 0x55, 0x0a, 0x00, 0x02, 0x02};

static struct spinlock netlock;

#define PORT_COUNT 2049
#define PORT_QUEUE_SIZE 16

struct udp_simplified {
  int offset;
  int len;
  int source;
  short source_port;
};

static struct udp_simplified *udp_ctor(struct eth *eth) {
  struct udp_simplified *this = kalloc();
  if (this != 0) {
    struct ip *ip = (struct ip *)(eth + 1);
    struct udp *u = (struct udp *)(ip + 1);
    char *old_data = (char *)(u + 1);
    this->offset = 0;
    this->len = ntohs(u->ulen) - sizeof(struct udp);
    this->source_port = ntohs(u->sport);
    this->source = ntohl(ip->ip_src);
    char *dt = (char *)(this + 1);
    memmove(dt, old_data, this->len);
  }
  return this;
}

struct port {
  struct spinlock lock;
  int listener_pid;

  int lh, lt;
  struct udp_simplified *queue[PORT_QUEUE_SIZE];
};

struct port ports_table[PORT_COUNT];

void netinit(void) {
  // initialize network here
  initlock(&netlock, "netlock");

  for (int i = 0; i < PORT_COUNT; ++i) {
    memset(ports_table + i, 0, sizeof(struct port));
    ports_table[i].listener_pid = -1;
    initlock(&ports_table[i].lock, "net::port_table_elem::lock");
  }
}

//
// bind(int port)
// prepare to receive UDP packets address to the port,
// i.e. allocate any queues &c needed.
//
uint64 sys_bind(void) {
  int port;
  int result;

  argint(0, &port);

  struct port *cport = ports_table + port;
  acquire(&ports_table[port].lock);
  if (cport->listener_pid != -1) {
    result = -1;
  } else {
    result = 0;
    cport->listener_pid = myproc()->pid;
  }
  release(&ports_table[port].lock);
  return result;
}

//
// unbind(int port)
// release any resources previously created by bind(port);
// from now on UDP packets addressed to port should be dropped.
//
uint64 sys_unbind(void) {
  int port;

  argint(0, &port);

  struct port *cport = ports_table + port;
  acquire(&cport->lock);
  if (cport->listener_pid == myproc()->pid) {
    for (uint i = cport->lh; i < cport->lt; ++i) {
      kfree(cport->queue[i]);
    }
    cport->lh = cport->lt = 0;
    cport->listener_pid = -1;
  } else {
    release(&cport->lock);
    return -1;
  }

  release(&cport->lock);
  return 0;
}

//
// recv(int dport, int *src, short *sport, char *buf, int maxlen)
// if there's a received UDP packet already queued that was
// addressed to dport, then return it.
// otherwise wait for such a packet.
//
// sets *src to the IP source address.
// sets *sport to the UDP source port.
// copies up to maxlen bytes of UDP payload to buf.
// returns the number of bytes copied,
// and -1 if there was an error.
//
// dport, *src, and *sport are host byte order.
// bind(dport) must previously have been called.
//
uint64 sys_recv(void) {
  int dport;
  uint64 src;
  uint64 sport;
  uint64 buffer;
  int maxlen;

  argint(0, &dport);
  argaddr(1, &src);
  argaddr(2, &sport);
  argaddr(3, &buffer);
  argint(4, &maxlen);

  if (dport < 0 || dport >= PORT_COUNT || maxlen < 0) {
    return -1;
  }

  struct port *cport = ports_table + dport;
  acquire(&cport->lock);

  struct proc *p = myproc();

  if (cport->listener_pid != p->pid) {
    release(&cport->lock);
    return -1;
  }

  while (cport->lh == cport->lt) {
    sleep(cport, &cport->lock);
  }

  struct udp_simplified *u = cport->queue[cport->lh];
  char *dt = (char *)(u + 1) + u->offset;
  int ok = 1;
  ok = ok && (copyout(p->pagetable, sport, (void *)&u->source_port,
                      sizeof(u->source_port)) == 0);
  ok = ok &&
       (copyout(p->pagetable, src, (void *)&u->source, sizeof(u->source)) == 0);
  int remaining = u->len - u->offset;
  int to_write = (maxlen > remaining ? remaining : maxlen);
  ok = ok && (copyout(p->pagetable, buffer, (void *)dt, to_write) == 0);

  if (ok) {
    if (to_write == remaining) {
      kfree(u);
      cport->lh = (cport->lh + 1) % PORT_QUEUE_SIZE;
    } else {
      u->offset += to_write;
    }
  }

  release(&cport->lock);
  return (ok ? to_write : -1);
}

// This code is lifted from FreeBSD's ping.c, and is copyright by the Regents
// of the University of California.
static unsigned short in_cksum(const unsigned char *addr, int len) {
  int nleft = len;
  const unsigned short *w = (const unsigned short *)addr;
  unsigned int sum = 0;
  unsigned short answer = 0;

  /*
   * Our algorithm is simple, using a 32 bit accumulator (sum), we add
   * sequential 16 bit words to it, and at the end, fold back all the
   * carry bits from the top 16 bits into the lower 16 bits.
   */
  while (nleft > 1) {
    sum += *w++;
    nleft -= 2;
  }

  /* mop up an odd byte, if necessary */
  if (nleft == 1) {
    *(unsigned char *)(&answer) = *(const unsigned char *)w;
    sum += answer;
  }

  /* add back carry outs from top 16 bits to low 16 bits */
  sum = (sum & 0xffff) + (sum >> 16);
  sum += (sum >> 16);
  /* guaranteed now that the lower 16 bits of sum are correct */

  answer = ~sum; /* truncate to 16 bits */
  return answer;
}

//
// send(int sport, int dst, int dport, char *buf, int len)
//
uint64 sys_send(void) {
  struct proc *p = myproc();
  int sport;
  int dst;
  int dport;
  uint64 bufaddr;
  int len;

  argint(0, &sport);
  argint(1, &dst);
  argint(2, &dport);
  argaddr(3, &bufaddr);
  argint(4, &len);

  int total = len + sizeof(struct eth) + sizeof(struct ip) + sizeof(struct udp);
  if (total > PGSIZE) return -1;

  char *buf = kalloc();
  if (buf == 0) {
    printf("sys_send: kalloc failed\n");
    return -1;
  }
  memset(buf, 0, PGSIZE);

  struct eth *eth = (struct eth *)buf;
  memmove(eth->dhost, host_mac, ETHADDR_LEN);
  memmove(eth->shost, local_mac, ETHADDR_LEN);
  eth->type = htons(ETHTYPE_IP);

  struct ip *ip = (struct ip *)(eth + 1);
  ip->ip_vhl = 0x45;  // version 4, header length 4*5
  ip->ip_tos = 0;
  ip->ip_len = htons(sizeof(struct ip) + sizeof(struct udp) + len);
  ip->ip_id = 0;
  ip->ip_off = 0;
  ip->ip_ttl = 100;
  ip->ip_p = IPPROTO_UDP;
  ip->ip_src = htonl(local_ip);
  ip->ip_dst = htonl(dst);
  ip->ip_sum = in_cksum((unsigned char *)ip, sizeof(*ip));

  struct udp *udp = (struct udp *)(ip + 1);
  udp->sport = htons(sport);
  udp->dport = htons(dport);
  udp->ulen = htons(len + sizeof(struct udp));

  char *payload = (char *)(udp + 1);
  if (copyin(p->pagetable, payload, bufaddr, len) < 0) {
    kfree(buf);
    printf("send: copyin failed\n");
    return -1;
  }

  if (e1000_transmit(buf, total) < 0) {
    kfree(buf);
    return -1;
  }

  return 0;
}

void ip_rx(char *buf, int len) {
  // don't delete this printf
  static int seen_ip = 0;
  if (seen_ip == 0) printf("ip_rx: received an IP packet\n");
  seen_ip = 1;

  struct eth *eth = (struct eth *)(buf);
  struct ip *ip = (struct ip *)(eth + 1);
  if (ip->ip_p == IPPROTO_UDP) {
    struct udp *u = (struct udp *)(ip + 1);
    uint16 port = ntohs(u->dport);
    struct port *cport = ports_table + port;

    acquire(&cport->lock);

    if (cport->listener_pid == -1) {
      goto udp_end;
    }

    int nlt = (cport->lt + 1) % PORT_QUEUE_SIZE;
    if (nlt == cport->lh) {
      goto udp_end;
    }

    struct udp_simplified *us = udp_ctor(eth);
    if (us == 0) {
      goto udp_end;
    }

    cport->queue[cport->lt] = us;
    cport->lt = nlt;
    wakeup(cport);
  udp_end:
    release(&cport->lock);
    return;
  } else {
    // what i should do in this case?
  }
}

//
// send an ARP reply packet to tell qemu to map
// xv6's ip address to its ethernet address.
// this is the bare minimum needed to persuade
// qemu to send IP packets to xv6; the real ARP
// protocol is more complex.
//
void arp_rx(char *inbuf) {
  static int seen_arp = 0;

  if (seen_arp) {
    return;
  }
  printf("arp_rx: received an ARP packet\n");
  seen_arp = 1;

  struct eth *ineth = (struct eth *)inbuf;
  struct arp *inarp = (struct arp *)(ineth + 1);

  char *buf = kalloc();
  if (buf == 0) panic("send_arp_reply");

  struct eth *eth = (struct eth *)buf;
  memmove(eth->dhost, ineth->shost,
          ETHADDR_LEN);  // ethernet destination = query source
  memmove(eth->shost, local_mac,
          ETHADDR_LEN);  // ethernet source = xv6's ethernet address
  eth->type = htons(ETHTYPE_ARP);

  struct arp *arp = (struct arp *)(eth + 1);
  arp->hrd = htons(ARP_HRD_ETHER);
  arp->pro = htons(ETHTYPE_IP);
  arp->hln = ETHADDR_LEN;
  arp->pln = sizeof(uint32);
  arp->op = htons(ARP_OP_REPLY);

  memmove(arp->sha, local_mac, ETHADDR_LEN);
  arp->sip = htonl(local_ip);
  memmove(arp->tha, ineth->shost, ETHADDR_LEN);
  arp->tip = inarp->sip;

  e1000_transmit(buf, sizeof(*eth) + sizeof(*arp));
}

void net_rx(char *buf, int len) {
  struct eth *eth = (struct eth *)buf;

  if (len >= sizeof(struct eth) + sizeof(struct arp) &&
      ntohs(eth->type) == ETHTYPE_ARP) {
    arp_rx(buf);
  } else if (len >= sizeof(struct eth) + sizeof(struct ip) &&
             ntohs(eth->type) == ETHTYPE_IP) {
    ip_rx(buf, len);
  }
  kfree(buf);
}
