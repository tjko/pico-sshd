/* ssh_server.c
   Copyright (C) 2025-2026 Timo Kokkonen <tjko@iki.fi>

   SPDX-License-Identifier: GPL-3.0-or-later

   This file is part of pico-sshd

   pico-sshd is free software: you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation, either version 3 of the License, or
   (at your option) any later version.

   pico-sshd is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with pico-sshd. If not, see <https://www.gnu.org/licenses/>.
*/

#include <stdio.h>
#include <string.h>
#include <time.h>
#include "pico/stdlib.h"
#include "pico/stdio/driver.h"
#include "pico/cyw43_arch.h"
#include "pico/aon_timer.h"
#include "lwip/pbuf.h"
#include "lwip/tcp.h"
#include <wolfssl/wolfcrypt/wc_port.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/coding.h>
#include <wolfssh/ssh.h>

#include "pico-sshd.h"
#include "pico-sshd/log.h"

extern char *sha512_crypt (const char *key, const char *salt);


#define SSH_DEFAULT_PORT 22
#define SSH_SERVER_MAX_CONN 1
#define SSH_CLIENT_POLL_TIME 1
/* After the client's EOF, polls (500 ms each) with no input left and no new output before
   the session is closed. */
#ifndef SSH_EOF_IDLE_POLLS
#define SSH_EOF_IDLE_POLLS 2
#endif
#if SSH_EOF_IDLE_POLLS < 1 || SSH_EOF_IDLE_POLLS > 255
#error "SSH_EOF_IDLE_POLLS must be 1 .. 255"
#endif
/* Refused (busy) connections are reset after this many coarse TCP ticks (500 ms each) if the
   client hasn't hung up after reading the message. */
#define SSH_BUSY_POLL_TIME 4
#define SSH_PROTO_ID_STR "SSH-2.0-picoSSH wolfSSHv" LIBWOLFSSH_VERSION_STRING "\r\n"
#define SSH_MSG_DISCONNECT_ID 1                   /* RFC 4253 section 11.1 */
#define SSH_BUSY_DESCRIPTION "Too many connections, try again later"

#define LOG_MAX_MSG_LEN 256

static int global_log_level = LOG_ERR;

static ssh_server_t *stdio_sshserv = NULL;
static void (*chars_available_callback)(void*) = NULL;
static void *chars_available_param = NULL;

static const char *ssh_default_banner = "\r\npico-sshd\r\n\r\n";
static const char* connected_text = "Connected.\r\n";

#ifndef LOG_MSG
#define LOG_MSG(...) { if (st) if (st->log_cb) st->log_cb(__VA_ARGS__); }
#endif



static void ssh_server_log_msg(int priority, const char *format, ...)
{
	va_list ap;
	char *buf;
	char tstamp[32];
	int len;
	uint core = get_core_num();

	if (priority > global_log_level)
		return;

	if (!(buf = malloc(LOG_MAX_MSG_LEN)))
		return;

	va_start(ap, format);
	vsnprintf(buf, LOG_MAX_MSG_LEN, format, ap);
	va_end(ap);

	if ((len = strnlen(buf, LOG_MAX_MSG_LEN - 1)) > 0) {
		/* If string ends with \n, remove it. */
		if (buf[len - 1] == '\n')
			buf[len - 1] = 0;
	}


	uint64_t t = to_us_since_boot(get_absolute_time());
	snprintf(tstamp, sizeof(tstamp), "[%6llu.%06llu][%u]",
		(t / 1000000), (t % 1000000), core);
	printf("%s %s %s\n", tstamp, "pico-sshd:", buf);

	free(buf);
}


static int ssh_server_default_auth_cb(void *ctx, const byte *login, word32 login_len,
				const byte *auth, word32 auth_len, int auth_type)
{
	ssh_user_auth_entry_t *users = (ssh_user_auth_entry_t*)ctx;
	int i = 0;
	int res = WOLFSSH_USERAUTH_INVALID_USER;


	if (!ctx || !login || !auth)
		return WOLFSSH_USERAUTH_FAILURE;

	/* Go through list of authentication entries */
	while (users[i].username) {
		ssh_user_auth_entry_t *u = &users[i++];

		if (!u->auth || auth_type != u->type)
			continue;
		if (strlen(u->username) < 1)
			continue;
		if (strcasecmp((const char*)login, u->username))
			continue;

		if (auth_type == WOLFSSH_USERAUTH_PASSWORD) {
			char *hash = NULL;

			if (strlen((char*)u->auth) > 0) {
				char *pw;
				if ((pw = malloc(auth_len + 1))) {
					memcpy(pw, auth, auth_len);
					pw[auth_len] = 0;
					hash = sha512_crypt(pw, (const char*)u->auth);
					memset(pw, 0, auth_len);
					free(pw);
				}
			}
			if (hash) {
				if (!strcmp(hash, (char*)u->auth)) {
					/* password matches */
					res = WOLFSSH_USERAUTH_SUCCESS;
					break;
				} else {
					/* password does not match */
					res = WOLFSSH_USERAUTH_INVALID_PASSWORD;
					break;
				}
			}
		}
		else if (auth_type == WOLFSSH_USERAUTH_PUBLICKEY) {
			if (auth_len == u->auth_len && !memcmp(auth, u->auth, auth_len)) {
				/* public key matches */
				res = WOLFSSH_USERAUTH_SUCCESS;
				break;
			} else {
				/* public key does not match */
				res = WOLFSSH_USERAUTH_INVALID_PUBLICKEY;
			}
		}
	}

	return res;
}


ssh_server_t* ssh_server_new(size_t rxbuf_size, size_t txbuf_size)
{
	ssh_server_t *st = calloc(1, sizeof(ssh_server_t));

	if (!st)
		return NULL;

	st->cstate = CS_NONE;
	st->log_cb = ssh_server_log_msg;
	st->auth_enabled = true;
	st->auth_cb = ssh_server_default_auth_cb;
	st->port = SSH_DEFAULT_PORT;
	st->banner = ssh_default_banner;
	st->allow_connect_cb = NULL;
	st->max_auth_tries = 6;

	ssh_ringbuffer_init(&st->rb_tcp_in, NULL, rxbuf_size);
	ssh_ringbuffer_init(&st->rb_in, NULL, rxbuf_size);
	ssh_ringbuffer_init(&st->rb_out, NULL, txbuf_size);

	LOG_MSG(LOG_DEBUG, "ssh_server_new(%u,%u): %p",
		rxbuf_size, txbuf_size, st);
	return st;
}


#if 0
static err_t ssh_server_sent(void *arg, struct tcp_pcb *pcb, u16_t len)
{
	ssh_server_t *st = (ssh_server_t*)arg;

	LOG_MSG(LOG_DEBUG, "ssh_server_sent: %u", len);
	return ERR_OK;
}
#endif


static err_t close_client_connection(struct tcp_pcb *pcb)
{
	err_t err = ERR_OK;

	tcp_arg(pcb, NULL);
	tcp_sent(pcb, NULL);
	tcp_recv(pcb, NULL);
	tcp_err(pcb, NULL);
	tcp_poll(pcb, NULL, 0);

	if ((err = tcp_close(pcb)) != ERR_OK) {
		tcp_abort(pcb);
		err = ERR_ABRT;
	}

	return err;
}


static err_t ssh_close_client_connection(ssh_server_t *st)
{
	err_t err = ERR_OK;

	st->cstate = CS_NONE;
	st->login[0] = 0;
	if (st->client) {
		err = close_client_connection(st->client);
		st->client = NULL;
	}
	if (st->rx_pending) {
		pbuf_free(st->rx_pending);
		st->rx_pending = NULL;
	}
	if (st->ssh) {
		wolfSSH_free(st->ssh);
		st->ssh = NULL;
	}

	LOG_MSG(LOG_DEBUG, "ssh_close_client_connection(%p): %d",
		st, err);
	return err;
}


/* Move channel data that wolfSSH has received into rb_in (channel 0) or discard it (other
   channels), as far as rb_in has room. Reading lets wolfSSH reopen the window for the client.
   Returns the number of bytes added to rb_in. */
static size_t ssh_drain_channel(ssh_server_t *st, word32 channel_id)
{
	uint8_t tmp[64];
	size_t added = 0;
	int res;

	do {
		word32 len = sizeof(tmp);

		if (channel_id == 0) {
			size_t space = ssh_ringbuffer_free(&st->rb_in);
			if (space < len)
				len = space;
			if (len < 1)
				break;
		}
		res = wolfSSH_ChannelIdRead(st->ssh, channel_id, tmp, len);
		if (res > 0 && channel_id == 0) {
			ssh_ringbuffer_add(&st->rb_in, tmp, res, false);
			added += (size_t)res;
		}
	} while (res > 0);

	return added;
}


static err_t ssh_process_input(ssh_server_t *st)
{
	int res, rc;
	word32 channel_id = 0;


	res = wolfSSH_worker(st->ssh, &channel_id);
	if (res < 0) {
		/* The worker returns the event (WS_CHAN_RXD, WS_EXTDATA, WS_EOF) even when its flush
		   of queued output then hit a full send buffer, which leaves WS_WANT_WRITE in
		   wolfSSH_get_error(). Only WS_FATAL_ERROR needs the error code. */
		rc = (res == WS_FATAL_ERROR) ? wolfSSH_get_error(st->ssh) : res;
		if (rc == WS_CHAN_RXD) {
			if (channel_id != 0) {
				LOG_MSG(LOG_DEBUG,"Data waiting for channel: %u", channel_id);
				ssh_drain_channel(st, channel_id);
			}
		}
		else if (rc == WS_CHANNEL_CLOSED) {
			/* wolfSSH has removed the channel the client closed, and doesn't say which one
			   it was. Without the session channel there is nothing more to do: the client
			   may keep the TCP connection open, so end the session here, or it would hold
			   the connection slot until TCP gives up. */
			if (!wolfSSH_ChannelFind(st->ssh, 0, WS_CHANNEL_ID_SELF)) {
				LOG_MSG(LOG_NOTICE, "SSH client closed the session channel");
				return ssh_close_client_connection(st);
			}
			LOG_MSG(LOG_DEBUG, "Channel closed");
			return ERR_OK;
		}
		else if (rc == WS_REKEYING) {
			/* Data that arrived with the rekey is drained below; the window credit for it
			   is held back by wolfSSH until the new keys are in use. */
			LOG_MSG(LOG_INFO, "SSH connection re-keying");
		}
		else if (rc == WS_EOF) {
			/* No more input from the client. Not an error: what it sent before is still
			   to be read, and the application may still be answering it. ssh_server_poll()
			   ends the session once both are done. */
			LOG_MSG(LOG_DEBUG, "SSH client sent EOF on channel %u", channel_id);
		}
		else if (rc == WS_EXTDATA) {
			/* Extended (stderr) data from the client: nothing reads it, so discard it. */
			uint8_t tmp[64];
			while (wolfSSH_ChannelIdReadExt(st->ssh, channel_id, tmp, sizeof(tmp)) > 0)
				;
		}
		else if (rc != WS_WANT_READ && rc != WS_WANT_WRITE) {
			LOG_MSG(LOG_NOTICE, "SSH unkown error: %d", rc);
			return ssh_close_client_connection(st);
		}
	}

	/* Drain channel 0 on every pass, not only when this pass received new data: if rb_in
	   was full when the data arrived, wolfSSH still holds it, and the client won't send
	   more (no new data, no WS_CHAN_RXD) until it is read. The poll callback brings us
	   back here once the application has made room in rb_in. */
	if (ssh_drain_channel(st, 0) > 0) {
		st->eof_idle_polls = 0;
		if (st->cstate == CS_CONNECT && chars_available_callback) {
			chars_available_callback(chars_available_param);
		}
	}

	return ERR_OK;
}


/* Move received data waiting in rx_pending into rb_tcp_in, as much as fits, and open the
   TCP window by that much. */
static void ssh_rx_pull(ssh_server_t *st)
{
	struct pbuf *p;
	size_t moved = 0;

	while ((p = st->rx_pending) != NULL) {
		size_t n = ssh_ringbuffer_free(&st->rb_tcp_in);
		if (p->len == 0) {
			/* empty pbuf in the chain: unlink and free it */
			st->rx_pending = p->next;
			p->next = NULL;
			pbuf_free(p);
			continue;
		}
		if (n == 0)
			break;
		if (n > p->len)
			n = p->len;
		ssh_ringbuffer_add(&st->rb_tcp_in, p->payload, n, false);
		st->rx_pending = pbuf_free_header(p, (u16_t)n);
		moved += n;
	}
	while (moved > 0 && st->client) {
		u16_t n = (u16_t)(moved > 0xffff ? 0xffff : moved);
		tcp_recved(st->client, n);
		moved -= n;
	}
}


static err_t ssh_server_login_step(ssh_server_t *st, struct tcp_pcb *pcb);


static err_t ssh_server_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
	ssh_server_t *st = (ssh_server_t*)arg;
	size_t len;


	if (!p) {
		/* Connection closed by client */
		LOG_MSG(LOG_NOTICE, "SSH client closed connection from %s:%u",
			ip4addr_ntoa(&pcb->remote_ip), pcb->remote_port);
		return ssh_close_client_connection(st);
	}
	if (err != ERR_OK) {
		/* unknown error... */
		LOG_MSG(LOG_WARNING, "ssh_server_recv: error received: %d", err);
		if (p)
			pbuf_free(p);
		return err;
	}

	/* Take all of it: what doesn't fit in rb_tcp_in now waits in rx_pending, and moves to
	   rb_tcp_in as wolfSSH reads (receive_cb()). The TCP window is opened only for what has
	   moved, so rx_pending never holds more than one TCP window (TCP_WND). lwIP can
	   hand over more than one segment at once (out-of-order segments that the new one
	   completes), so the chain can be longer than rb_tcp_in. */
	if (st->rx_pending)
		pbuf_cat(st->rx_pending, p);
	else
		st->rx_pending = p;
	ssh_rx_pull(st);

	if ((len = ssh_ringbuffer_used(&st->rb_tcp_in)) > 0) {
		if (st->cstate == CS_CONNECT)
			return ssh_process_input(st);
		if (st->cstate == CS_ACCEPT)
			return ssh_server_login_step(st, pcb);
	}

	return ERR_OK;
}


static int ssh_server_flush_buffer(ssh_server_t *st)
{
	void *rbuf;
	int waiting;
	int wcount = 0;
	word32 channel_id = 0;


	if (!st)
		return -1;
	if (st->cstate != CS_CONNECT) {
		ssh_ringbuffer_flush(&st->rb_out);
		return 0;
	}

	while ((waiting = ssh_ringbuffer_used(&st->rb_out)) > 0) {
		size_t len = ssh_ringbuffer_peek(&st->rb_out, &rbuf, waiting);
		if (len > 0) {
			/* Sends at most one packet (limited by the client's window and maximum
			   packet size): may take less than len. */
			int res = wolfSSH_ChannelIdSend(st->ssh, channel_id, rbuf, len);
			if (res <= 0)
				break;
			ssh_ringbuffer_read(&st->rb_out, NULL, (size_t)res);
			wcount++;
		} else {
			break;
		}
	}
	if (wcount > 0)
		st->eof_idle_polls = 0;

	return wcount;
}


/* After the client's EOF on the session channel: true when there is nothing left to do,
   meaning the application has read all input (ssh_process_input() has just moved everything
   wolfSSH held into rb_in, so an empty rb_in means none is left) and all output has been
   handed to TCP. */
static bool ssh_eof_done(ssh_server_t *st)
{
	WOLFSSH_CHANNEL *ch = wolfSSH_ChannelFind(st->ssh, 0, WS_CHANNEL_ID_SELF);

	if (!ch || !wolfSSH_ChannelGetEof(ch))
		return false;
	return ssh_ringbuffer_used(&st->rb_in) == 0 && ssh_ringbuffer_used(&st->rb_out) == 0 &&
		!wolfSSH_OutputPending(st->ssh);
}



/* One step of the SSH handshake and authentication. Called when input arrives (recv) and
   from the poll callback, so a login doesn't wait for the 500 ms poll between steps. Returns
   ERR_ABRT if the connection had to be aborted: lwIP must not touch the pcb again. */
static err_t ssh_server_login_step(ssh_server_t *st, struct tcp_pcb *pcb)
{
	int res, err;

	if ((res = wolfSSH_accept(st->ssh)) == WS_SUCCESS) {
		LOG_MSG(LOG_DEBUG, "wolfSSH_accept(): ok");
		st->cstate = CS_CONNECT;
		strncpy(st->login, wolfSSH_GetUsername(st->ssh), sizeof(st->login) - 1);
		st->login[sizeof(st->login) - 1] = 0;
		ssh_ringbuffer_add(&st->rb_out, connected_text, strlen(connected_text), true);

		/* The client often sends its channel requests right behind the last
		   authentication packet: handle what has already arrived, and send the
		   greeting, without waiting for the next poll. */
		if (ssh_ringbuffer_used(&st->rb_tcp_in) > 0) {
			if (ssh_process_input(st) == ERR_ABRT)
				return ERR_ABRT;
		}
		if (st->client == pcb)
			ssh_server_flush_buffer(st);
		return ERR_OK;
	}

	err = wolfSSH_get_error(st->ssh);
	if (err == WS_WANT_READ || err == WS_WANT_WRITE)
		return ERR_OK;
	if (err == WS_USER_AUTH_E) {
		LOG_MSG(LOG_NOTICE, "SSH connection rejected from %s:%u",
			ip4addr_ntoa(&pcb->remote_ip), pcb->remote_port);
	} else {
		LOG_MSG(LOG_INFO, "wolfSSH_accept(): failed: %d (%d)", err, res);
	}
	/* ERR_ABRT if the connection had to be aborted: lwIP must not touch it again. */
	return ssh_close_client_connection(st);
}


static err_t ssh_server_poll(void *arg, struct tcp_pcb *pcb)
{
	ssh_server_t *st = (ssh_server_t*)arg;

	if (st->cstate == CS_ACCEPT) {
		return ssh_server_login_step(st, pcb);
	}
	else if (st->cstate == CS_CONNECT) {
		if (ssh_process_input(st) == ERR_ABRT)
			return ERR_ABRT;
		if (st->client != pcb)
			return ERR_OK;
		ssh_server_flush_buffer(st);

		/* The client has sent EOF (e.g. `echo cmd | ssh host`): end the session once the
		   input is consumed and the output sent, and no new output has appeared for
		   SSH_EOF_IDLE_POLLS polls, which gives the application time to answer the last
		   input it read. */
		if (!ssh_eof_done(st)) {
			st->eof_idle_polls = 0;
		} else if (st->eof_idle_polls >= SSH_EOF_IDLE_POLLS) {
			LOG_MSG(LOG_NOTICE, "SSH client sent EOF and the session is idle: closing");
			return (ssh_close_client_connection(st) == ERR_ABRT ? ERR_ABRT : ERR_OK);
		} else {
			/* A pass that moved input or output reset the counter (drain, flush) and
			   ends here at 1, so the close comes only after SSH_EOF_IDLE_POLLS more
			   polls with nothing to do. */
			st->eof_idle_polls++;
		}
	}

	return ERR_OK;
}


static void ssh_server_err(void *arg, err_t err)
{
	ssh_server_t *st = (ssh_server_t*)arg;

	if (err == ERR_ABRT)
		return;

	if (err == ERR_RST) {
		LOG_MSG(LOG_ERR,"SSH client disconnected: connection reset");
	} else {
		LOG_MSG(LOG_ERR,"ssh_server_err: client connection error: %d", err);
	}
	/* lwIP has already freed the pcb: forget it rather than close it again. */
	st->client = NULL;
	ssh_close_client_connection(st);
}


/* Refusing a connection while the server is busy: instead of a bare TCP reset, send our
   version string and an unencrypted SSH_MSG_DISCONNECT ("too many connections"), which SSH
   clients show to the user, then close once the client hangs up (or reset the connection if it
   doesn't, see busy_poll()). This runs in the accept
   callback, and anyone who can reach the port can trigger it, so it uses no heap and keeps at
   most SSH_BUSY_MAX_PENDING such connections open. */

static void put_u32be(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

/* Build an SSH binary packet as sent before key exchange (RFC 4253 section 6: no MAC, block
   size 8) carrying SSH_MSG_DISCONNECT. Returns its length, or 0 if buf is too small. */
static size_t build_disconnect_packet(uint8_t *buf, size_t size, uint32_t reason,
				const char *desc)
{
	size_t dlen = strlen(desc);
	size_t payload = 1 + 4 + 4 + dlen + 4;   /* msg, reason, description, language */
	size_t pad = 8 - ((4 + 1 + payload) % 8);
	size_t plen;
	uint8_t *p = buf;

	if (pad < 4)
		pad += 8;
	plen = 1 + payload + pad;                 /* padding_length, payload, padding */
	if (4 + plen > size)
		return 0;
	put_u32be(p, (uint32_t)plen); p += 4;
	*p++ = (uint8_t)pad;
	*p++ = SSH_MSG_DISCONNECT_ID;
	put_u32be(p, reason); p += 4;
	put_u32be(p, (uint32_t)dlen); p += 4;
	memcpy(p, desc, dlen); p += dlen;
	put_u32be(p, 0); p += 4;                  /* language tag: empty */
	memset(p, 0, pad); p += pad;
	return (size_t)(p - buf);
}

/* The callbacks' arg is the refused connection's slot in ssh_server_t.busy[]. */
static err_t busy_close(struct tcp_pcb **slot, struct tcp_pcb *pcb)
{
	*slot = NULL;
	tcp_arg(pcb, NULL);
	tcp_recv(pcb, NULL);
	tcp_err(pcb, NULL);
	tcp_poll(pcb, NULL, 0);
	if (tcp_close(pcb) != ERR_OK) {
		tcp_abort(pcb);
		return ERR_ABRT;
	}
	return ERR_OK;
}

static err_t busy_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
	(void)err;
	if (!p)		/* the client hung up after reading the message */
		return busy_close((struct tcp_pcb **)arg, pcb);
	/* Discard the client's version string and KEXINIT: closing with unread data would
	   make lwIP send a reset, which can destroy the message before the client reads it. */
	tcp_recved(pcb, p->tot_len);
	pbuf_free(p);
	return ERR_OK;
}

/* The client didn't hang up in time: reset the connection. A graceful close here would leave
   the pcb in FIN_WAIT until the client closes too (or for TCP_FIN_WAIT_TIMEOUT, 20 s, or longer
   if it doesn't acknowledge), no longer counted in busy[], so a client that keeps connecting
   could fill lwIP's pcb table and keep everyone out. Any client that reads the message has
   hung up by now. */
static err_t busy_poll(void *arg, struct tcp_pcb *pcb)
{
	struct tcp_pcb **slot = (struct tcp_pcb **)arg;

	*slot = NULL;
	tcp_arg(pcb, NULL);
	tcp_recv(pcb, NULL);
	tcp_err(pcb, NULL);
	tcp_poll(pcb, NULL, 0);
	tcp_abort(pcb);
	return ERR_ABRT;
}

static void busy_err(void *arg, err_t err)
{
	(void)err;
	*(struct tcp_pcb **)arg = NULL;	/* lwIP has already freed the pcb */
}

/* Returns ERR_OK if the client is being told; anything else makes lwIP reset the connection. */
static err_t ssh_server_reject_busy(ssh_server_t *st, struct tcp_pcb *pcb)
{
	uint8_t msg[sizeof(SSH_PROTO_ID_STR) - 1 + 4 + 1 + 13 + sizeof(SSH_BUSY_DESCRIPTION) + 12];
	size_t id_len = sizeof(SSH_PROTO_ID_STR) - 1;
	struct tcp_pcb **slot = NULL;
	size_t len;

	for (int i = 0; i < SSH_BUSY_MAX_PENDING && !slot; i++) {
		if (!st->busy[i])
			slot = &st->busy[i];
	}
	if (!slot)
		return ERR_MEM;

	memcpy(msg, SSH_PROTO_ID_STR, id_len);
	len = build_disconnect_packet(msg + id_len, sizeof(msg) - id_len,
				WOLFSSH_DISCONNECT_TOO_MANY_CONNECTIONS, SSH_BUSY_DESCRIPTION);
	if (!len || tcp_write(pcb, msg, (u16_t)(id_len + len), TCP_WRITE_FLAG_COPY) != ERR_OK)
		return ERR_MEM;

	*slot = pcb;
	tcp_arg(pcb, slot);
	tcp_recv(pcb, busy_recv);
	tcp_err(pcb, busy_err);
	tcp_poll(pcb, busy_poll, SSH_BUSY_POLL_TIME);
	tcp_output(pcb);
	return ERR_OK;
}


static err_t ssh_server_accept(void *arg, struct tcp_pcb *pcb, err_t err)
{
	ssh_server_t *st = (ssh_server_t*)arg;
	WOLFSSH *ssh = NULL;

	if (!pcb || err != ERR_OK) {
		LOG_MSG(LOG_ERR, "ssh_server_accept: failure: %d", err);
		return ERR_VAL;
	}

	if (st->allow_connect_cb) {
		if (st->allow_connect_cb(&pcb->remote_ip) <= 0) {
			LOG_MSG(LOG_ERR, "SSH connection rejected from %s",
				ip4addr_ntoa(&pcb->remote_ip));
			return ERR_MEM;
		}
	}

	LOG_MSG(LOG_NOTICE, "SSH accepted connection from %s:%u",
		ip4addr_ntoa(&pcb->remote_ip), pcb->remote_port);

	if (st->cstate != CS_NONE) {
		LOG_MSG(LOG_ERR, "SSH connection rejected: too many connections");
		/* Tell the client why, if there's room to; otherwise lwIP resets the connection. */
		return ssh_server_reject_busy(st, pcb);
	}

	if (!(ssh = wolfSSH_new(st->ssh_ctx))) {
		LOG_MSG(LOG_ERR, "ssh_server_accept: failed to create SSH session");
		return ERR_MEM;
	}
	wolfSSH_SetUserAuthCtx(ssh, st);
	wolfSSH_SetUserAuthResultCtx(ssh, st);
	wolfSSH_SetIOReadCtx(ssh, st);
	wolfSSH_SetIOWriteCtx(ssh, st);
	wolfSSH_SetChannelReqCtx(ssh, st);

	st->ssh = ssh;
	st->client = pcb;
	st->auth_tries = 0;
	st->eof_idle_polls = 0;
	st->login[0] = 0;
	st->cstate = CS_ACCEPT;
	tcp_arg(pcb, st);
#if 0
	tcp_sent(pcb, ssh_server_sent);
#endif
	tcp_recv(pcb, ssh_server_recv);
	tcp_poll(pcb, ssh_server_poll, SSH_CLIENT_POLL_TIME);
	tcp_err(pcb, ssh_server_err);

	ssh_ringbuffer_flush(&st->rb_tcp_in);
	ssh_ringbuffer_flush(&st->rb_in);
	ssh_ringbuffer_flush(&st->rb_out);

	return ERR_OK;
}


static int receive_cb(WOLFSSH* ssh, void* buf, word32 buf_len, void *ctx)
{
	ssh_server_t *st = ctx;
	size_t size;
	int res;


	if (!ctx)
		return WS_CBIO_ERR_GENERAL;

	ssh_rx_pull(st);
	if ((size = ssh_ringbuffer_used(&st->rb_tcp_in)) < 1)
		return WS_CBIO_ERR_WANT_READ;

	if (size > buf_len)
		size = buf_len;
	res = ssh_ringbuffer_read(&st->rb_tcp_in, buf, size);

	return (res == 0 ? size : 0);
}


static int send_cb(WOLFSSH* ssh, void* buf, word32 buf_len, void *ctx)
{
	struct ssh_server_t *st = ctx;
	word32 len;
	err_t err;


	if (!ctx)
		return WS_CBIO_ERR_GENERAL;
	if (!st->client)
		return WS_CBIO_ERR_CONN_CLOSE;

	if (buf_len < 1)
		return 0;

	/* Queue only what fits: wolfSSH handles partial sends and calls again with the rest.
	   A packet larger than the free send space would otherwise never be accepted. */
	len = tcp_sndbuf(st->client);
	if (len > buf_len)
		len = buf_len;
	if (len > 0xffff)
		len = 0xffff;
	if (len < 1)
		return WS_CBIO_ERR_WANT_WRITE;

	err = tcp_write(st->client, buf, (u16_t)len, TCP_WRITE_FLAG_COPY);
	if (err == ERR_MEM)
		return WS_CBIO_ERR_WANT_WRITE;	/* send queue full: retried on the next poll */
	if (err != ERR_OK)
		return WS_CBIO_ERR_GENERAL;
	tcp_output(st->client);

	return (int)len;
}


static int user_auth_types_cb(WOLFSSH *ssh, void *ctx)
{
	struct ssh_server_t *st = ctx;
	int ret = 0;

	if (!ssh || !st)
		return WS_BAD_ARGUMENT;

	if (!st->auth_enabled)
		return WOLFSSH_USERAUTH_NONE;
	if (st->auth_cb)
		ret |= WOLFSSH_USERAUTH_PASSWORD | WOLFSSH_USERAUTH_PUBLICKEY;

	return ret;
}

#if 0
static int user_auth_result_cb(byte res, WS_UserAuthData* auth_data, void* ctx)
{
	ssh_server_t *st = ctx;
	char tmpbuf[64];

	if (st) {
		if (auth_data->type == WOLFSSH_USERAUTH_PUBLICKEY) {
			ssh_server_get_pubkey_hash(auth_data->sf.publicKey.publicKey,
						auth_data->sf.publicKey.publicKeySz,
						tmpbuf, sizeof(tmpbuf));
			if (res == WOLFSSH_USERAUTH_SUCCESS) {
				LOG_MSG(LOG_NOTICE, "SSH accepted publickey for %s (SHA256:%s)",
					auth_data->username, tmpbuf);
			} else {
				LOG_MSG(LOG_NOTICE, "SSH failed publickey authentication for %s",
					auth_data->username);
			}
		} else {
			LOG_MSG(LOG_NOTICE, "user_auth_result_cb: unhandled auth type");
		}
	}

	return WS_SUCCESS;
}
#endif

static int user_auth_cb(byte auth_type, WS_UserAuthData* auth_data, void *ctx)
{
        ssh_server_t *st = ctx;
	int ret = WOLFSSH_USERAUTH_FAILURE;

	if (!auth_data || !st || !ctx)
		return ret;
	if (!st->auth_cb)
		return ret;


	if (auth_type == WOLFSSH_USERAUTH_PASSWORD) {
		ret = st->auth_cb(st->auth_cb_ctx,
				auth_data->username,
				auth_data->usernameSz,
				auth_data->sf.password.password,
				auth_data->sf.password.passwordSz,
				auth_type);
		if (ret == WOLFSSH_USERAUTH_SUCCESS) {
			LOG_MSG(LOG_NOTICE, "SSH accepted password for user %s", auth_data->username);
		} else if (ret == WOLFSSH_USERAUTH_INVALID_USER) {
			LOG_MSG(LOG_NOTICE, "SSH failed password for invalid user %s",
				auth_data->username);
		} else {
			LOG_MSG(LOG_NOTICE, "SSH failed password for user %s",
				auth_data->username);
		}
	}
	else if (auth_type == WOLFSSH_USERAUTH_PUBLICKEY) {
		char hash[64];
		ret = st->auth_cb(st->auth_cb_ctx,
				auth_data->username,
				auth_data->usernameSz,
				auth_data->sf.publicKey.publicKey,
				auth_data->sf.publicKey.publicKeySz,
				auth_type);
		ssh_server_get_pubkey_hash(auth_data->sf.publicKey.publicKey,
					auth_data->sf.publicKey.publicKeySz,
					hash, sizeof(hash));
		if (ret == WOLFSSH_USERAUTH_SUCCESS) {
			if (auth_data->sf.publicKey.hasSignature)
				LOG_MSG(LOG_NOTICE, "SSH accepted publickey for %s (SHA256:%s)",
					auth_data->username, hash);
		} else if (ret == WOLFSSH_USERAUTH_INVALID_USER) {
			LOG_MSG(LOG_INFO, "SSH failed publickey authentication for invalid user"
				" %s (SHA256:%s)", auth_data->username, hash);
		} else {
			LOG_MSG(LOG_INFO, "SSH failed publickey authentication for user"
				" %s (SHA256:%s)", auth_data->username, hash);
		}
	}
	else if (auth_type == WOLFSSH_USERAUTH_NONE && !st->auth_enabled) {
		ret = WOLFSSH_USERAUTH_SUCCESS;
		LOG_MSG(LOG_NOTICE, "SSH unauthenticated connection accepted for user %s",
			auth_data->username);
	}
	else {
		ret = WOLFSSH_USERAUTH_INVALID_AUTHTYPE;
	}


	/* Check for too many failed authentication attempts... */
	if (ret != WOLFSSH_USERAUTH_SUCCESS && ret != WOLFSSH_USERAUTH_INVALID_AUTHTYPE) {
		st->auth_tries++;
		if (st->max_auth_tries > 0 && st->auth_tries >= st->max_auth_tries) {
			LOG_MSG(LOG_NOTICE, "SSH too many failed authentication attempts for %s",
				auth_data->username);
			ret = WOLFSSH_USERAUTH_REJECTED;
		}
	}

	return ret;
}


static int channel_req_shell_cb(WOLFSSH_CHANNEL *channel, void *ctx)
{
        ssh_server_t *st = ctx;
	word32 id = 0;

	wolfSSH_ChannelGetId(channel, &id, WS_CHANNEL_ID_SELF);
	LOG_MSG(LOG_INFO, "SSH opening shell on channel: %u", id);

	return WS_SUCCESS;
}


static int channel_req_subsys_cb(WOLFSSH_CHANNEL *channel, void *ctx)
{
        ssh_server_t *st = ctx;

	LOG_MSG(LOG_INFO, "SSH subsystem not implemented: %s",
		wolfSSH_ChannelGetSessionCommand(channel));

	return WS_ERROR;
}


static int channel_req_exec_cb(WOLFSSH_CHANNEL *channel, void *ctx)
{
        ssh_server_t *st = ctx;

	LOG_MSG(LOG_INFO, "SSH exec not implemented: %s",
		wolfSSH_ChannelGetSessionCommand(channel));

	return WS_ERROR;
}


static bool ssh_server_open(ssh_server_t *st) {
	struct tcp_pcb *pcb = NULL;
	WOLFSSH_CTX *ctx = NULL;
	int pkey_count = 0;
	err_t err;

	if (!st)
		return false;

	if (!(ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL))) {
		LOG_MSG(LOG_ERR, "ssh_server_open: failed to create SSH context");
		goto panic;
	}

	wolfSSH_CTX_SetBanner(ctx, st->banner);
	wolfSSH_CTX_SetSshProtoIdStr(ctx, SSH_PROTO_ID_STR);
	wolfSSH_SetUserAuth(ctx, user_auth_cb);
#if 0
	wolfSSH_SetUserAuthResult(ctx, user_auth_result_cb);
#endif
	wolfSSH_SetUserAuthTypes(ctx, user_auth_types_cb);
	wolfSSH_SetIORecv(ctx, receive_cb);
	wolfSSH_SetIOSend(ctx, send_cb);
	wolfSSH_CTX_SetChannelReqShellCb(ctx, channel_req_shell_cb);
	wolfSSH_CTX_SetChannelReqSubsysCb(ctx, channel_req_subsys_cb);
	wolfSSH_CTX_SetChannelReqExecCb(ctx, channel_req_exec_cb);

	for (int i = 0; i < MAX_SERVER_PKEYS && st->pkeys[i].key; i++) {
		const ssh_server_pkey_t *pk = &st->pkeys[i];

		if (wolfSSH_CTX_UsePrivateKey_buffer(ctx, pk->key, pk->key_len, pk->key_type) < 0) {
			LOG_MSG(LOG_ERR, "ssh_server_open: failed to load server private key");
			goto panic;
		}
		pkey_count++;
	}
	if (pkey_count < 1) {
		LOG_MSG(LOG_ERR, "ssh_server_open: no private keys defined");
		goto panic;
	}

	if (!(pcb = tcp_new_ip_type(IPADDR_TYPE_ANY))) {
		LOG_MSG(LOG_ERR, "ssh_server_open: failed to create pcb");
		goto panic;
	}

	if ((err = tcp_bind(pcb, NULL, st->port)) != ERR_OK) {
		LOG_MSG(LOG_ERR, "ssh_server_open: cannot bind to port %d: %d", st->port, err);
		goto panic;
	}

	if (!(st->listen = tcp_listen_with_backlog(pcb, SSH_SERVER_MAX_CONN))) {
		LOG_MSG(LOG_ERR, "ssh_server_open: failed to listen on port %d", st->port);
		goto panic;
	}

	st->ssh_ctx = ctx;
	tcp_arg(st->listen, st);
	tcp_accept(st->listen, ssh_server_accept);

	return true;

panic:
	if (pcb)
		tcp_abort(pcb);
	if (ctx)
		wolfSSH_CTX_free(ctx);

	return false;
}


static err_t ssh_server_close(void *arg) {
	ssh_server_t *st = (ssh_server_t*)arg;
	err_t err = ERR_OK;

	if (!arg)
		return ERR_VAL;

	st->cstate = CS_NONE;

	if (st->client) {
		err = ssh_close_client_connection(st);
	}

	/* Refused connections still being told so point into st: close them now. */
	for (int i = 0; i < SSH_BUSY_MAX_PENDING; i++) {
		if (st->busy[i])
			busy_close(&st->busy[i], st->busy[i]);
	}

	if (st->listen) {
		tcp_arg(st->listen, NULL);
		tcp_accept(st->listen, NULL);
		if ((err = tcp_close(st->listen)) != ERR_OK) {
			LOG_MSG(LOG_NOTICE, "ssh_server_close: failed to close listen pcb: %d",
				err);
			tcp_abort(st->listen);
			err = ERR_ABRT;
		}
		st->listen = NULL;
	}

	if (st->ssh_ctx) {
		wolfSSH_CTX_free(st->ssh_ctx);
		st->ssh_ctx = NULL;
	}

	return err;
}


static void stdio_ssh_out_chars(const char *buf, int length)
{
	size_t len;

	if (!stdio_sshserv)
		return;
	if (stdio_sshserv->cstate != CS_CONNECT)
		return;

	if ((len = ssh_ringbuffer_free(&stdio_sshserv->rb_out)) < 1)
		return;

	if (len > length)
		len = length;

	cyw43_arch_lwip_begin();
	ssh_ringbuffer_add(&stdio_sshserv->rb_out, buf, len, false);
	ssh_server_flush_buffer(stdio_sshserv);
	cyw43_arch_lwip_end();
}


static int stdio_ssh_in_chars(char *buf, int length)
{
	size_t len;

	if (!stdio_sshserv || length < 1)
		return PICO_ERROR_NO_DATA;
	if (stdio_sshserv->cstate != CS_CONNECT)
		return PICO_ERROR_NO_DATA;
	if ((len = ssh_ringbuffer_used(&stdio_sshserv->rb_in)) < 1)
		return PICO_ERROR_NO_DATA;

	if (len > length)
		len = length;

	cyw43_arch_lwip_begin();
	ssh_ringbuffer_read(&stdio_sshserv->rb_in, (uint8_t*)buf, len);
	cyw43_arch_lwip_end();

	return len;
}


static void stdio_ssh_set_chars_available_callback(void (*fn)(void*), void *param)
{
    chars_available_callback = fn;
    chars_available_param = param;
}


static stdio_driver_t stdio_ssh_driver = {
	.out_chars = stdio_ssh_out_chars,
	.in_chars = stdio_ssh_in_chars,
	.set_chars_available_callback = stdio_ssh_set_chars_available_callback,
	.crlf_enabled = PICO_STDIO_DEFAULT_CRLF
};


static void stdio_ssh_init(ssh_server_t *st)
{
	stdio_sshserv = st;
	chars_available_callback = NULL;
	chars_available_param = NULL;
	stdio_set_driver_enabled(&stdio_ssh_driver, true);
}


static void stdio_ssh_close(ssh_server_t *st)
{
	if (!stdio_sshserv || stdio_sshserv != st)
		return;
	stdio_set_driver_enabled(&stdio_ssh_driver, false);
	stdio_sshserv = NULL;
	chars_available_callback = NULL;
	chars_available_param = NULL;
}


bool ssh_server_start(ssh_server_t *st, bool stdio)
{
	cyw43_arch_lwip_begin();
	bool res = ssh_server_open(st);
	if (!res) {
		ssh_server_close(st);
	} else {
		if (stdio)
			stdio_ssh_init(st);
	}
	cyw43_arch_lwip_end();

	return res;
}


void ssh_server_destroy(ssh_server_t *st)
{
	cyw43_arch_lwip_begin();
	stdio_ssh_close(st);
	ssh_server_close(st);
	cyw43_arch_lwip_end();
	ssh_ringbuffer_destroy(&st->rb_tcp_in);
	ssh_ringbuffer_destroy(&st->rb_in);
	ssh_ringbuffer_destroy(&st->rb_out);
}


int ssh_server_add_priv_key(ssh_server_t *st, int type, const uint8_t *key, uint32_t key_len)
{
	if (!st || !key || key_len < 1)
		return -1;

	for (int i = 0; i < MAX_SERVER_PKEYS; i++) {
		if (st->pkeys[i].key == NULL) {
			st->pkeys[i].key = key;
			st->pkeys[i].key_len = key_len;
			st->pkeys[i].key_type = type;
			return 0;
		}
	}

	return 1;
}


bool ssh_server_client_connected(ssh_server_t *st)
{
	return (st->cstate == CS_NONE ? false : true);
}


err_t ssh_server_get_client_ip(const ssh_server_t *st, ip_addr_t *ip, uint16_t *port)
{
	if (st->cstate == CS_NONE || !st->client)
		return ERR_CONN;

	cyw43_arch_lwip_begin();
	if (ip)
		ip_addr_set(ip, &st->client->remote_ip);
	if (port)
		*port = st->client->remote_port;
	cyw43_arch_lwip_end();

	return ERR_OK;
}


const char* ssh_server_connection_state_name(enum ssh_connection_state state)
{
	switch (state) {
	case CS_NONE:
		return "No Connection";
	case CS_ACCEPT:
		return "Accepted";
	case CS_CONNECT:
		return "Connected";
	}
	return "Unknown";
}


err_t ssh_server_disconnect_client(ssh_server_t *st)
{
	err_t res = ERR_OK;
	ip_addr_t ip;
	uint16_t port;
	char *login = NULL;

	if (st->client) {
		ip_addr_set(&ip, &st->client->remote_ip);
		port = st->client->remote_port;
		login = strndup(st->login, MAX_LOGIN_LENGTH);
		cyw43_arch_lwip_begin();
		res = ssh_close_client_connection(st);
		cyw43_arch_lwip_end();
		LOG_MSG(LOG_NOTICE,"SSH user (%s) disconnected from %s:%u",
			login ? login : "<unknown>", ip4addr_ntoa(&ip), port);
	}
	st->cstate = CS_NONE;

	if (login)
		free(login);

	return res;
}


const char *ssh_server_get_pubkey_hash(const void *pkey, uint32_t pkey_len,
				char *str_buf, uint32_t str_buf_len)
{
	uint8_t hash[WC_SHA256_DIGEST_SIZE];
	word32 out_len = str_buf_len;

	if (!pkey || pkey_len < 1 || !str_buf || str_buf_len < 1)
		return NULL;

	if (wc_Sha256Hash(pkey, pkey_len, hash))
		return NULL;

	if (Base64_Encode_NoNl(hash, sizeof(hash), (byte*)str_buf, &out_len))
		return NULL;

	if (out_len > str_buf_len)
		out_len = str_buf_len;
	str_buf[out_len - 1] = 0;

	return str_buf;
}


void ssh_server_log_level(int priority)
{
	global_log_level = priority;
}


#if 0
time_t ssh_server_mytime(time_t *t)
{
	time_t tnow = 0;
	struct timespec ts;

	if (aon_timer_is_running()) {
		if (aon_timer_get_time(&ts)) {
			tnow = ts.tv_sec;
		}
	}
	if (t)
		*t = tnow;

	return tnow;
}
#endif

/* eof :-) */
