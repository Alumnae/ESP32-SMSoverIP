#pragma once

#include <Arduino.h>
#include <stddef.h>
#include <stdint.h>

// Lightweight 3GPP TS 33.203 ipsec-3gpp (Gm interface) ESP transport-mode SA.
// Runs *inside* the SWu IPsec tunnel for carriers (e.g. Vodafone UK/IT) whose
// P-CSCF requires integrity-protected/encrypted SIP after 401 Security-Server.
struct GmIpsecSa {
    bool active = false;
    bool useAesCbc = true; // false = ealg=null
    uint32_t ueSpiC = 123456;
    uint32_t ueSpiS = 123457;
    uint16_t uePortC = 31100;
    uint16_t uePortS = 31200;

    uint32_t pcscfSpiC = 0;
    uint32_t pcscfSpiS = 0;
    uint16_t pcscfPortC = 0;
    uint16_t pcscfPortS = 0;

    uint8_t ck[16] = {0}; // Confidentiality key (AES-128-CBC)
    uint8_t ik[16] = {0}; // Integrity key (HMAC-SHA-1-96)
    uint32_t seqOut = 1;
    uint16_t ipId = 100;

    // Last unwrap failure diagnostics (1=len 2=spi 3=icv 4=align 5=size 6=pad/next-hdr 7=udp-len)
    mutable uint8_t lastFail = 0;
    mutable uint8_t lastNext = 0;
    mutable uint32_t lastSpi = 0;
    mutable uint16_t lastEnc = 0;

    // Minimal TCP endpoint (passive on UE port-s, or active client on UE port-c for TIM).
    uint8_t tcpState = 0; // 0 closed, 1 SYN_RCVD, 2 ESTABLISHED, 3 SYN_SENT
    uint8_t tcpClient = 0; // 0 passive (port-s / pcscfSpiC), 1 active (port-c / pcscfSpiS)
    uint16_t tcpPeerPort = 0;
    uint32_t tcpSeq = 0;
    uint32_t tcpAck = 0;
    bool rxViaTcp = false;

    // Generic L4 over ESP transport mode (proto 17 UDP / 6 TCP).
    size_t wrapL4(const IPAddress &srcIp, const IPAddress &dstIp, uint8_t proto, uint32_t dstSpi,
                  const uint8_t *l4, size_t l4Len, uint8_t *outIpPkt, size_t outMax);
    bool unwrapL4(const uint8_t *ipPkt, size_t ipLen, uint8_t &protoOut,
                  uint8_t *l4Out, size_t l4Max, size_t &l4LenOut) const;

    void reset() { *this = GmIpsecSa{}; }

    bool parseSecurityServer(const char *hdr);
    void setKeys(const uint8_t ckIn[16], const uint8_t ikIn[16]);

    // Build an IPv4 (proto 50 ESP transport) packet carrying UDP(src=uePortC, dst=pcscfPortS) + sipPayload.
    size_t wrapUdp(const IPAddress &srcIp, const IPAddress &dstIp,
                   uint16_t srcPort, uint16_t dstPort, uint32_t dstSpi,
                   const uint8_t *udpPayload, size_t payloadLen,
                   uint8_t *outIpPkt, size_t outMax);

    // Unwrap an inbound IPv4 proto 50 ESP transport packet into its UDP payload (SIP).
    bool unwrapUdp(const uint8_t *ipPkt, size_t ipLen,
                   uint16_t &srcPortOut, uint16_t &dstPortOut,
                   uint8_t *payloadOut, size_t payloadMax, size_t &payloadLenOut) const;
};
