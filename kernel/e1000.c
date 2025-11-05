#include "defs.h"
#include "e1000_dev.h"
#include "memlayout.h"
#include "param.h"
#include "proc.h"
#include "riscv.h"
#include "spinlock.h"
#include "types.h"

#ifndef static_assert
#define static_assert(a, b) \
  do {                      \
    switch (0)              \
    case 0:                 \
    case (a):;              \
  } while (0)
#endif

#define TX_RING_SIZE 16
static struct tx_desc tx_ring[TX_RING_SIZE] __attribute__((aligned(16)));
static char *tx_bufs[TX_RING_SIZE];

#define RX_RING_SIZE 16
static struct rx_desc rx_ring[RX_RING_SIZE] __attribute__((aligned(16)));
static char *rx_bufs[RX_RING_SIZE];

// error table
#define EFULLRING -1

// remember where the e1000's registers live.
static volatile uint32 *regs;

#define E1000_REG(offset_word) *(regs + offset_word)

#define CTL E1000_REG(E1000_CTL)     /* Device Control Register - RW */
#define ICR E1000_REG(E1000_ICR)     /* Interrupt Cause Read - R */
#define IMS E1000_REG(E1000_IMS)     /* Interrupt Mask Set - RW */
#define RCTL E1000_REG(E1000_RCTL)   /* RX Control - RW */
#define TCTL E1000_REG(E1000_TCTL)   /* TX Control - RW */
#define TIPG E1000_REG(E1000_TIPG)   /* TX Inter-packet gap -RW */
#define RDBAL E1000_REG(E1000_RDBAL) /* RX Descriptor Base Address Low - RW */
#define RDTR E1000_REG(E1000_RDTR)   /* RX Delay Timer */
#define RADV E1000_REG(E1000_RADV)   /* RX Interrupt Absolute Delay Timer */
#define RDH E1000_REG(E1000_RDH)     /* RX Descriptor Head - RW */
#define RDT E1000_REG(E1000_RDT)     /* RX Descriptor Tail - RW */
#define RDLEN E1000_REG(E1000_RDLEN) /* RX Descriptor Length - RW */
#define RSRPD E1000_REG(E1000_RSRPD) /* RX Small Packet Detect Interrupt */
#define TDBAL E1000_REG(E1000_TDBAL) /* TX Descriptor Base Address Low - RW */
#define TDLEN E1000_REG(E1000_TDLEN) /* TX Descriptor Length - RW */
#define TDH E1000_REG(E1000_TDH)     /* TX Descriptor Head - RW */
#define TDT E1000_REG(E1000_TDT)     /* TX Descriptor Tail - RW */
#define MTA E1000_REG(E1000_MTA)     /* Multicast Table Array - RW Array */
#define RA E1000_REG(E1000_RA)       /* Receive Address - RW Array */

struct spinlock e1000_rx_lock;
struct spinlock e1000_tx_lock;

void net_rx(char *buf, int len);

// called by pci_init().
// xregs is the memory address at which the
// e1000's registers are mapped.
void e1000_init(uint32 *xregs) {
  int i;

  initlock(&e1000_tx_lock, "e1000_tx");
  initlock(&e1000_rx_lock, "e1000_rx");

  regs = xregs;

  // Reset the device
  IMS = 0;  // disable interrupts
  CTL |= E1000_CTL_RST;
  IMS = 0;  // redisable interrupts
  __sync_synchronize();

  // [E1000 14.5] Transmit initialization
  memset(tx_ring, 0, sizeof(tx_ring));
  for (i = 0; i < TX_RING_SIZE; i++) {
    tx_ring[i].status = E1000_TXD_STAT_DD;
    tx_bufs[i] = 0;
  }

  TDBAL = (uint64)tx_ring;
  static_assert(sizeof(tx_ring) % 128 == 0,
                "e1000 tx_ring sizeof should be dividable by 128");
  TDLEN = sizeof(tx_ring);
  TDH = TDT = 0;

  // [E1000 14.4] Receive initialization
  memset(rx_ring, 0, sizeof(rx_ring));
  for (i = 0; i < RX_RING_SIZE; i++) {
    rx_bufs[i] = kalloc();
    if (!rx_bufs[i]) panic("e1000");
    rx_ring[i].addr = (uint64)rx_bufs[i];
  }
  RDBAL = (uint64)rx_ring;
  static_assert(sizeof(rx_ring) % 128 == 0,
                "e1000 rx_ring sizeof should be dividable by 128");
  RDH = 0;
  RDT = RX_RING_SIZE - 1;
  RDLEN = sizeof(rx_ring);

  // filter by qemu's MAC address, 52:54:00:12:34:56
  regs[E1000_RA] = 0x12005452;
  regs[E1000_RA + 1] = 0x5634 | (1 << 31);
  // multicast table
  for (int i = 0; i < 4096 / 32; i++) regs[E1000_MTA + i] = 0;

  // transmitter control bits.
  regs[E1000_TCTL] = E1000_TCTL_EN |                  // enable
                     E1000_TCTL_PSP |                 // pad short packets
                     (0x10 << E1000_TCTL_CT_SHIFT) |  // collision stuff
                     (0x40 << E1000_TCTL_COLD_SHIFT);
  TIPG = 10 | (8 << 10) | (6 << 20);  // inter-pkt gap

  RCTL = E1000_RCTL_EN |       // enable receiver
         E1000_RCTL_BAM |      // enable broadcast
         E1000_RCTL_SZ_2048 |  // 2048-byte rx buffers
         E1000_RCTL_SECRC;     // strip CRC

  // ask e1000 for receive interrupts.
  RDTR = 0;        // interrupt after every received packet (no timer)
  RADV = 0;        // interrupt after every packet (no timer)
  IMS = (1 << 7);  // RXDW -- Receiver Descriptor Write Back
}

int e1000_transmit(char *buf, int len) {
  if (len > 4096) panic("e1000: extremely large package");

  acquire(&e1000_tx_lock);
  uint32 tdt = TDT;
  struct tx_desc *cur_desc = tx_ring + tdt;
  if ((cur_desc->status & E1000_TXD_STAT_DD) == 0) {
    release(&e1000_tx_lock);
    return EFULLRING;
  }
  if (tx_bufs[tdt] != 0) {
    kfree(tx_bufs[tdt]);
  }
  tx_bufs[tdt] = buf;
  cur_desc->addr = (uint64)buf;
  cur_desc->length = len;
  cur_desc->cmd = E1000_TXD_CMD_EOP | E1000_TXD_CMD_RS;
  TDT = (tdt + 1) % TX_RING_SIZE;
  release(&e1000_tx_lock);
  return 0;
}

static void e1000_recv(void) {
  acquire(&e1000_rx_lock);

  while (1) {
    uint32 PKG = (RDT + 1) % RX_RING_SIZE;
    struct rx_desc *cur_desc = rx_ring + PKG;
    if ((cur_desc->status & E1000_RXD_STAT_DD) == 0) {
      break;
    }
    char *mem = kalloc();
    if (mem == 0) {
      break;
    }
    net_rx(rx_bufs[PKG], cur_desc->length);
    rx_bufs[PKG] = mem;
    cur_desc->addr = (uint64)mem;
    cur_desc->status = 0;
    RDT = PKG;
  }
  release(&e1000_rx_lock);
}

void e1000_intr(void) {
  // tell the e1000 we've seen this interrupt;
  // without this the e1000 won't raise any
  // further interrupts.
  ICR = 0xffffffff;

  printf("e1000_interrupt\n");
  e1000_recv();
}
