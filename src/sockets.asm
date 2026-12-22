;=============================================================================
; Sockets: up to TCP_SOCKETS TCP connections
;=============================================================================
; A connection's state is the context block (CTX_START..CTX_END in eth.asm).
; With TCP_SOCKETS > 1 each socket keeps a copy of it in RING_BUFFER_BANK,
; and the block holds one of them, CTX_CUR: switching saves the block to that
; socket's place and loads another's (two DMA copies, CTX_SWITCH).  Each
; socket has rings of its own; the block says where (CTX_RX_HI ...).
;
; The caller's calls act on the selected socket, CTX_SEL (ETH_SOCKET_SELECT,
; 0 after ETH_INIT).  A TCP segment for another socket switches that one in
; while it is handled (TCP_DEMUX), and ETH_STATUS_POLL runs the timers of
; every open socket; both switch back before they return.  Events (EV_*) stay
; latched in their socket until it is selected and they are read
; (ETH_STATUS_POLL or ETH_STATUS_EVENTS).
;
; Places in RING_BUFFER_BANK: socket 0 has the rings of a one-socket build
; and keeps its context at SOCKET0_SAVE; socket n (1..) has $2000 bytes at
; EXTRA_SOCKETS_BASE + (n - 1) * $2000:
;   +$0000 receive ring (4 KB)  +$1000 send ring (2 KB)
;   +$1800 saved segment        +$1e00 saved context
;=============================================================================

;=============================================================================
; ETH_SOCKET_SELECT ($760C)
; In:  A = socket (0..TCP_SOCKETS-1)
; Out: C=0: A = its TCP_STATE, X = TCP_SOCKETS.  The calls that follow act on
;      it; its events are kept (ETH_STATUS_EVENTS, $7612, reads them).
;      C=1: no such socket, A = 0, X = TCP_SOCKETS; the selection is kept.
;=============================================================================
ETH_SOCKET_SELECT:
    cmp #TCP_SOCKETS
    bcs _bad
.if TCP_SOCKETS > 1
    sta CTX_SEL
    tax
    jsr CTX_SWITCH
.endif
    lda TCP_STATE
    ldx #TCP_SOCKETS
    clc
    rts
_bad:
    lda #$00
    ldx #TCP_SOCKETS
    sec
    rts

;=============================================================================
; ETH_SOCKET_OPTIONS ($7624)
; In:  A = the selected socket's options, SO_* bits; others are ignored
; Out: A = the options it has now, C=0.  (Before this call existed the entry
;      returned A = 0, so a caller can tell an option was not taken.)  They
;      stay until changed or ETH_INIT: set them for each new connection.
;   SO_NO_RX_CHECKSUM ($01): received TCP segments are not summed (their
;      lengths are still checked; the IP header's checksum is still summed).
;      For a stream from a machine on the same LAN, where Ethernet's CRC
;      already checks each frame: it saves about 0.7 ms a full segment.
;=============================================================================
SO_NO_RX_CHECKSUM = $01
SO_ALL = SO_NO_RX_CHECKSUM
ETH_SOCKET_OPTIONS:
    and #SO_ALL
    sta TCP_SOCK_OPTIONS
    clc
    rts

.if TCP_SOCKETS > 1

SOCKET_SPAN = $2000
.cerror (RING_BUFFER_BASE & $ff) != 0 || (TCP_OOO_BUFFER_BASE & $ff) != 0, "with TCP_SOCKETS > 1 the rings start on a page"
.cerror (EXTRA_SOCKETS_BASE & (TX_RING_SIZE - 1)) != 0, "EXTRA_SOCKETS_BASE must be aligned to the send ring's size"
.cerror EXTRA_SOCKETS_BASE + (TCP_SOCKETS - 1) * SOCKET_SPAN > $10000, "the sockets do not fit in RING_BUFFER_BANK"
.cerror CTX_SIZE > $0200, "the context no longer fits its place"
.cerror (SOCKET0_SAVE & $ff) != 0, "SOCKET0_SAVE must start on a page"
.cerror SOCKET0_SAVE + CTX_SIZE > $10000, "SOCKET0_SAVE must stay in its bank"
; nothing of socket 0 in the other sockets' space, and its context clear of its rings
EXTRA_SOCKETS_END = EXTRA_SOCKETS_BASE + (TCP_SOCKETS - 1) * SOCKET_SPAN
.cerror RING_BUFFER_BASE < EXTRA_SOCKETS_END && EXTRA_SOCKETS_BASE < RING_BUFFER_BASE + $1000, "the extra sockets overlap the receive ring"
.cerror TCP_OOO_BUFFER_BASE < EXTRA_SOCKETS_END && EXTRA_SOCKETS_BASE < TCP_OOO_BUFFER_BASE + TCP_MSS, "the extra sockets overlap the saved segment"
.cerror SOCKET0_SAVE < EXTRA_SOCKETS_END && EXTRA_SOCKETS_BASE < SOCKET0_SAVE + CTX_SIZE, "the extra sockets overlap SOCKET0_SAVE"
.cerror TX_RING_BANK == RING_BUFFER_BANK && TX_RING_BASE < EXTRA_SOCKETS_END && EXTRA_SOCKETS_BASE < TX_RING_BASE + TX_RING_SIZE, "the extra sockets overlap the send ring"
.cerror SOCKET0_SAVE < RING_BUFFER_BASE + $1000 && RING_BUFFER_BASE < SOCKET0_SAVE + CTX_SIZE, "SOCKET0_SAVE overlaps the receive ring"
.cerror SOCKET0_SAVE < TCP_OOO_BUFFER_BASE + TCP_MSS && TCP_OOO_BUFFER_BASE < SOCKET0_SAVE + CTX_SIZE, "SOCKET0_SAVE overlaps the saved segment"
.cerror TX_RING_BANK == RING_BUFFER_BANK && SOCKET0_SAVE < TX_RING_BASE + TX_RING_SIZE && TX_RING_BASE < SOCKET0_SAVE + CTX_SIZE, "SOCKET0_SAVE overlaps the send ring"

CTX_CUR:    .byte 0                     ; the socket in the block
CTX_SEL:    .byte 0                     ; the socket the caller selected

; per socket: the pages of its rings and of its saved context
SOCK_RX_HI:
    .byte >RING_BUFFER_BASE
    .for _i = 0, _i < TCP_SOCKETS - 1, _i += 1
    .byte >(EXTRA_SOCKETS_BASE + _i * SOCKET_SPAN)
    .next
SOCK_TX_HI:
    .byte >TX_RING_BASE
    .for _i = 0, _i < TCP_SOCKETS - 1, _i += 1
    .byte >(EXTRA_SOCKETS_BASE + _i * SOCKET_SPAN + $1000)
    .next
SOCK_TX_BANK:
    .byte TX_RING_BANK
    .fill TCP_SOCKETS - 1, RING_BUFFER_BANK
SOCK_OOO_HI:
    .byte >TCP_OOO_BUFFER_BASE
    .for _i = 0, _i < TCP_SOCKETS - 1, _i += 1
    .byte >(EXTRA_SOCKETS_BASE + _i * SOCKET_SPAN + $1800)
    .next
SOCK_SAVE_HI:
    .byte >SOCKET0_SAVE
    .for _i = 0, _i < TCP_SOCKETS - 1, _i += 1
    .byte >(EXTRA_SOCKETS_BASE + _i * SOCKET_SPAN + $1e00)
    .next

; per socket: what TCP_DEMUX and the poll look at, copied when it is saved
SH_STATE:       .fill TCP_SOCKETS, 0    ; TCP_STATE
SH_LISTEN:      .fill TCP_SOCKETS, 0    ; TCP_LISTEN_ENABLED
SH_LPORT_HI:    .fill TCP_SOCKETS, 0    ; LOCAL_PORT
SH_LPORT_LO:    .fill TCP_SOCKETS, 0
SH_RPORT_HI:    .fill TCP_SOCKETS, 0    ; REMOTE_PORT
SH_RPORT_LO:    .fill TCP_SOCKETS, 0
SH_RIP0:        .fill TCP_SOCKETS, 0    ; REMOTE_IP
SH_RIP1:        .fill TCP_SOCKETS, 0
SH_RIP2:        .fill TCP_SOCKETS, 0
SH_RIP3:        .fill TCP_SOCKETS, 0
SH_LISTEN_HI:   .fill TCP_SOCKETS, 0    ; TCP_LISTEN_PORT
SH_LISTEN_LO:   .fill TCP_SOCKETS, 0
SH_EVENTS:      .fill TCP_SOCKETS, 0    ; TCP_EVENT_FLAG
SH_BUSY:        .fill TCP_SOCKETS, 0    ; not 0: its timers or sends have work
SOCK_BIT:       .byte 1, 2, 4, 8, 16, 32, 64, 128

;=============================================================================
; Every socket as ETH_CLEAR_DRIVER_STATE left the block, each with its own
; rings; socket 0 in the block and selected.
;=============================================================================
CTX_INIT_ALL:
    ldx #TCP_SOCKETS - 1
_init_loop:
    stx CTX_CUR
    lda SOCK_RX_HI,x
    sta CTX_RX_HI
    lda SOCK_TX_HI,x
    sta CTX_TX_HI
    lda SOCK_TX_BANK,x
    sta CTX_TX_BANK
    lda SOCK_OOO_HI,x
    sta CTX_OOO_HI
    phx
    jsr CTX_SAVE
    plx
    dex
    bpl _init_loop
    lda #$00
    sta CTX_SEL
    rts

;=============================================================================
; CTX_SWITCH: socket X into the block (the one there saved first).
; A, X clobbered; Y, Z kept.
;=============================================================================
CTX_SWITCH:
    cpx CTX_CUR
    beq _same
    phx
    jsr CTX_SAVE
    plx
    jmp CTX_LOAD
_same:
    rts

; the block to socket CTX_CUR's place
CTX_SAVE:
    ldx CTX_CUR
    jsr CTX_SHADOW
    lda #<CTX_START
    sta CTX_DMA_SRC
    lda #>CTX_START
    sta CTX_DMA_SRC+1
    lda #EXEC_BANK
    sta CTX_DMA_SRC+2
    lda #$00
    sta CTX_DMA_DST
    lda SOCK_SAVE_HI,x
    sta CTX_DMA_DST+1
    lda #RING_BUFFER_BANK
    sta CTX_DMA_DST+2
    bra CTX_DMA

; socket X's context into the block
CTX_LOAD:
    stx CTX_CUR
    lda #$00
    sta CTX_DMA_SRC
    lda SOCK_SAVE_HI,x
    sta CTX_DMA_SRC+1
    lda #RING_BUFFER_BANK
    sta CTX_DMA_SRC+2
    lda #<CTX_START
    sta CTX_DMA_DST
    lda #>CTX_START
    sta CTX_DMA_DST+1
    lda #EXEC_BANK
    sta CTX_DMA_DST+2
CTX_DMA:
    jsr MEGA65_IO_ENABLE
    php
    sei
    sta $D707
    .byte $80                   ; enhanced dma - src bits 20-27
    .byte $00
    .byte $81                   ; enhanced dma - dest bits 20-27
    .byte $00
    .byte $00                   ; end of job options
    .byte $00                   ; copy
    .word CTX_SIZE
CTX_DMA_SRC:
    .byte $00, $00, $00         ; src lsb, msb, bank
CTX_DMA_DST:
    .byte $00, $00, $00         ; dest lsb, msb, bank
    .byte $00                   ; command high byte
    .word $0000                 ; modulo (ignored)
    plp
    rts

; what TCP_DEMUX and the poll look at, of the block, for socket X
CTX_SHADOW:
    lda TCP_STATE
    sta SH_STATE,x
    lda TCP_LISTEN_ENABLED
    sta SH_LISTEN,x
    lda LOCAL_PORT
    sta SH_LPORT_HI,x
    lda LOCAL_PORT+1
    sta SH_LPORT_LO,x
    lda REMOTE_PORT
    sta SH_RPORT_HI,x
    lda REMOTE_PORT+1
    sta SH_RPORT_LO,x
    lda REMOTE_IP
    sta SH_RIP0,x
    lda REMOTE_IP+1
    sta SH_RIP1,x
    lda REMOTE_IP+2
    sta SH_RIP2,x
    lda REMOTE_IP+3
    sta SH_RIP3,x
    lda TCP_LISTEN_PORT
    sta SH_LISTEN_HI,x
    lda TCP_LISTEN_PORT+1
    sta SH_LISTEN_LO,x
    lda TCP_EVENT_FLAG
    sta SH_EVENTS,x
    ; Busy, unless CLOSED, or connected with nothing to send, nothing
    ; unacknowledged, no close pending, no saved segment and the whole
    ; window advertised (so no window update can be due).
    lda TCP_STATE
    beq _idle
    cmp #TCP_STATE_ESTABLISHED
    beq +
    cmp #TCP_STATE_CLOSE_WAIT
    bne _busy
+   lda TXQ_COUNT
    ora TXQ_COUNT+1
    ora TX_UNACK_PENDING
    ora TCP_CLOSE_PENDING
    ora TCP_OOO_VALID
    bne _busy
    lda ADV_WINDOW_LAST_HI
    cmp #TCP_RECV_WINDOW_CAP_HI
    bcc _busy
    bne _idle
    lda ADV_WINDOW_LAST_LO
    cmp #TCP_RECV_WINDOW_CAP_LO
    bcc _busy
_idle:
    lda #$00
    .byte $2c                   ; bit abs: skips the lda #$01
_busy:
    lda #$01
    sta SH_BUSY,x
    rts

;=============================================================================
; TCP_DEMUX: the socket a received TCP segment is for into the block: the one
; with its addresses and ports (not CLOSED), else one listening on its
; destination port (CLOSED and listening, as INCOMING_TCP_PACKET's passive
; open wants).  For none the block stays as it is, and INCOMING_TCP_PACKET
; answers with a reset as before.
; Out: C=1 a socket was found (and is in the block), C=0 none.
;=============================================================================
TCP_DEMUX:
    ldx CTX_CUR
    jsr CTX_SHADOW
    lda ETH_RX_FRAME_PAYLOAD+0
    and #$0f
    asl
    asl
    tay                         ; Y = the TCP header in the payload
    ldx #TCP_SOCKETS - 1
_tuple:
    lda SH_STATE,x
    beq _tuple_next
    lda ETH_RX_FRAME_PAYLOAD+2,y
    cmp SH_LPORT_HI,x
    bne _tuple_next
    lda ETH_RX_FRAME_PAYLOAD+3,y
    cmp SH_LPORT_LO,x
    bne _tuple_next
    lda ETH_RX_FRAME_PAYLOAD+0,y
    cmp SH_RPORT_HI,x
    bne _tuple_next
    lda ETH_RX_FRAME_PAYLOAD+1,y
    cmp SH_RPORT_LO,x
    bne _tuple_next
    lda ETH_RX_FRAME_PAYLOAD+12
    cmp SH_RIP0,x
    bne _tuple_next
    lda ETH_RX_FRAME_PAYLOAD+13
    cmp SH_RIP1,x
    bne _tuple_next
    lda ETH_RX_FRAME_PAYLOAD+14
    cmp SH_RIP2,x
    bne _tuple_next
    lda ETH_RX_FRAME_PAYLOAD+15
    cmp SH_RIP3,x
    beq _found
_tuple_next:
    dex
    bpl _tuple

    ldx #TCP_SOCKETS - 1
_listener:
    lda SH_STATE,x
    bne _listener_next
    lda SH_LISTEN,x
    beq _listener_next
    lda ETH_RX_FRAME_PAYLOAD+2,y
    cmp SH_LISTEN_HI,x
    bne _listener_next
    lda ETH_RX_FRAME_PAYLOAD+3,y
    cmp SH_LISTEN_LO,x
    beq _found
_listener_next:
    dex
    bpl _listener
    clc
    rts
_found:
    jsr CTX_SWITCH
    sec
    rts

;=============================================================================
; ETH_STATUS_POLL's timers and sends for every open socket but the selected
; one (which it has done itself), then the selected one back in the block.
;=============================================================================
CTX_TICK_OTHERS:
    ldx #TCP_SOCKETS - 1
_others:
    cpx CTX_SEL
    beq _others_next
    lda SH_BUSY,x
    beq _others_next            ; nothing to do
    phx
    jsr CTX_SWITCH
    jsr ETH_SOCKET_TICK
    plx
_others_next:
    dex
    bpl _others
    ldx CTX_SEL
    jmp CTX_SWITCH

;=============================================================================
; X = the sockets but the selected one with events to read, or CLOSED: a
; bit each (bit n: socket n).  ETH_STATUS_POLL returns it.
;=============================================================================
CTX_EVENT_MASK:
    lda #$00
    sta _mask
    ldx #TCP_SOCKETS - 1
_mask_loop:
    cpx CTX_SEL
    beq _mask_next
    lda SH_EVENTS,x
    bne _mask_set
    lda SH_STATE,x
    bne _mask_next
_mask_set:
    lda SOCK_BIT,x
    ora _mask
    sta _mask
_mask_next:
    dex
    bpl _mask_loop
    ldx _mask
    rts
_mask:
    .byte 0

.endif                                  ; TCP_SOCKETS > 1
