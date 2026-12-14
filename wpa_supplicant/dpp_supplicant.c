/*
 * wpa_supplicant - DPP
 * Copyright (c) 2017, Qualcomm Atheros, Inc.
 * Copyright (c) 2018-2020, The Linux Foundation
 * Copyright (c) 2021-2022, Qualcomm Innovation Center, Inc.
 * Copyright 2022 Morse Micro
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 */

#include "utils/includes.h"
#ifndef MM_IOT_DPP_DISABLE_CONFIG_KEY
#include <openssl/pem.h>
#endif

#include "utils/common.h"
#include "utils/eloop.h"
#include "utils/ip_addr.h"
#include "utils/base64.h"
#include "common/dpp.h"
#include "common/gas.h"
#include "common/gas_server.h"
#include "common/ieee802_11_common.h"
#include "crypto/random.h"
#include "rsn_supp/wpa.h"
#include "rsn_supp/pmksa_cache.h"
#include "wpa_supplicant_i.h"
#include "config.h"
#include "driver_i.h"
#include "offchannel.h"
#include "gas_query.h"
#include "bss.h"
#include "scan.h"
#include "notify.h"
#include "dpp_supplicant.h"

#ifdef CONFIG_DPP2
#define DEFAULT_CHIRP_FOREVER_START_DELAY_S     (2)
#define CHIRP_FOREVER_WATCHDOG_INTERVAL_S       (30)
#define CHIRP_TX_STATUS_TIMEOUT_S               (5)
#define DPP_RETRY_SCAN_DWELL_TU                 (200)
#define DPP_PRESENCE_ANNOUNCEMENT_SCAN_TRIES    (2)
#endif

static int wpas_dpp_listen_start(struct wpa_supplicant *wpa_s,
				 unsigned int freq, unsigned int freq_offset);
static void wpas_dpp_reply_wait_timeout(void *eloop_ctx, void *timeout_ctx);
static void wpas_dpp_auth_conf_wait_timeout(void *eloop_ctx, void *timeout_ctx);
static void wpas_dpp_auth_success(struct wpa_supplicant *wpa_s, int initiator);
static void wpas_dpp_tx_status(struct wpa_supplicant *wpa_s,
			       unsigned int freq, unsigned int freq_offset,
			       const u8 *dst,
			       const u8 *src, const u8 *bssid,
			       const u8 *data, size_t data_len,
			       enum offchannel_send_action_result result);
static void wpas_dpp_init_timeout(void *eloop_ctx, void *timeout_ctx);
static int wpas_dpp_auth_init_next(struct wpa_supplicant *wpa_s);
static void
wpas_dpp_tx_pkex_status(struct wpa_supplicant *wpa_s,
			unsigned int freq, unsigned int freq_offset,
			const u8 *dst,
			const u8 *src, const u8 *bssid,
			const u8 *data, size_t data_len,
			enum offchannel_send_action_result result);
static void wpas_dpp_gas_client_timeout(void *eloop_ctx, void *timeout_ctx);
static struct dpp_bootstrap_info *
wpas_dpp_pkex_finish(struct wpa_supplicant *wpa_s, const u8 *peer,
		     unsigned int freq, unsigned int freq_offset);
#ifdef CONFIG_DPP2
static void wpas_dpp_reconfig_reply_wait_timeout(void *eloop_ctx,
						 void *timeout_ctx);
static void wpas_dpp_start_gas_client(struct wpa_supplicant *wpa_s);
static int wpas_dpp_process_conf_obj(void *ctx,
				     struct dpp_authentication *auth);
static bool wpas_dpp_tcp_msg_sent(void *ctx, struct dpp_authentication *auth);
static void wpas_dpp_chirp_scan_res_handler(struct wpa_supplicant *wpa_s,
					    struct wpa_scan_results *scan_res);
#endif /* CONFIG_DPP2 */
#ifdef CONFIG_DPP3
static void wpas_dpp_pb_next(void *eloop_ctx, void *timeout_ctx);
static void wpas_dpp_pb_discovery_t2e(void *eloop_ctx, void *timeout_ctx);
static void wpas_dpp_pb_scan_res_handler(struct wpa_supplicant *wpa_s,
					 struct wpa_scan_results *scan_res);
#endif /* CONFIG_DPP3 */

static const u8 broadcast[ETH_ALEN] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

/* Use a hardcoded Transaction ID 1 in Peer Discovery frames since there is only
 * a single transaction in progress at any point in time. */
static const u8 TRANSACTION_ID = 1;


/* Absolute frequency in kHz, as reported to the user in DPP-RESULT. */
static unsigned int wpas_dpp_sess_freq_khz(unsigned int freq,
					   unsigned int freq_offset)
{
	if (!freq)
		return 0;
	return freq * 1000 + freq_offset;
}


static enum dpp_tx_status
wpas_dpp_tx_status_to_session(enum offchannel_send_action_result result)
{
	switch (result) {
	case OFFCHANNEL_SEND_ACTION_SUCCESS:
		return DPP_TX_ACKED;
	case OFFCHANNEL_SEND_ACTION_NO_ACK:
		return DPP_TX_NO_ACK;
	default:
		return DPP_TX_FAILED;
	}
}


/* Get the session log for an exchange that is under way. Chirping does not
 * count: the chirp log outlives the chirp so an authentication can adopt it.
 */
static struct dpp_session *
wpas_dpp_exchange_sess(struct wpa_supplicant *wpa_s)
{
	if (wpa_s->dpp_auth && wpa_s->dpp_auth->sess.active)
		return &wpa_s->dpp_auth->sess;
	if (wpa_s->dpp_pkex && wpa_s->dpp_pkex->sess.active)
		return &wpa_s->dpp_pkex->sess;
	if (wpa_s->dpp_handover_sess.active)
		return &wpa_s->dpp_handover_sess;
	if (wpa_s->dpp_pb_sess.active)
		return &wpa_s->dpp_pb_sess;
	return NULL;
}


/* Is the PKEX in flight the one the push button flow set up? Called from the
 * shared PKEX path, so it has to answer without CONFIG_DPP3 too.
 */
static bool wpas_dpp_pkex_is_pb(struct wpa_supplicant *wpa_s)
{
#ifdef CONFIG_DPP3
	return wpa_s->dpp_pb_bi && wpa_s->dpp_pkex_bi == wpa_s->dpp_pb_bi;
#else /* CONFIG_DPP3 */
	return false;
#endif /* CONFIG_DPP3 */
}


/* See dpp_session_resolve_frame(). */
static struct dpp_session *
wpas_dpp_frame_sess(struct wpa_supplicant *wpa_s, const u8 *peer, u8 pa_type)
{
	struct dpp_session *sessions[] = {
		wpa_s->dpp_auth ? &wpa_s->dpp_auth->sess : NULL,
		wpa_s->dpp_pkex ? &wpa_s->dpp_pkex->sess : NULL,
		&wpa_s->dpp_handover_sess,
		&wpa_s->dpp_pb_sess,
		&wpa_s->dpp_chirp_sess,
	};

	return dpp_session_resolve_frame(sessions, ARRAY_SIZE(sessions), peer,
					 pa_type);
}


/**
 * wpas_dpp_qr_code - Parse and add DPP bootstrapping info from a QR Code
 * @wpa_s: Pointer to wpa_supplicant data
 * @cmd: DPP URI read from a QR Code
 * Returns: Identifier of the stored info or -1 on failure
 */
int wpas_dpp_qr_code(struct wpa_supplicant *wpa_s, const char *cmd)
{
	struct dpp_bootstrap_info *bi;
	struct dpp_authentication *auth = wpa_s->dpp_auth;

	bi = dpp_add_qr_code(wpa_s->dpp, cmd);
	if (!bi)
		return -1;

	if (auth && auth->response_pending &&
	    dpp_notify_new_qr_code(auth, bi) == 1) {
		wpa_printf(MSG_DEBUG,
			   "DPP: Sending out pending authentication response");
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_TX "dst=" MACSTR
			" freq=%u freq_offset=%u chan=%d type=%d type_str=%s",
			MAC2STR(auth->peer_mac_addr), auth->curr_freq, auth->curr_freq_offset,
			ieee80211_freq_to_display_chan(auth->curr_freq, auth->curr_freq_offset,
						       wpa_s->conf->country),
			DPP_PA_AUTHENTICATION_RESP,
			dpp_pa_frame_type_txt(DPP_PA_AUTHENTICATION_RESP));
		offchannel_send_action(wpa_s, auth->curr_freq, auth->curr_freq_offset,
				       auth->peer_mac_addr, wpa_s->own_addr,
				       broadcast,
				       wpabuf_head(auth->resp_msg),
				       wpabuf_len(auth->resp_msg),
				       500, wpas_dpp_tx_status, 0);
	}

#ifdef CONFIG_DPP2
	dpp_controller_new_qr_code(wpa_s->dpp, bi);
#endif /* CONFIG_DPP2 */

	return bi->id;
}


int wpas_dpp_bootstrap_gen(struct wpa_supplicant *wpa_s, const char *cmd)
{
	return dpp_bootstrap_gen(wpa_s->dpp, cmd);
}


const char * wpas_dpp_bootstrap_get_uri(struct wpa_supplicant *wpa_s,
					unsigned int id)
{
	return dpp_bootstrap_get_uri(wpa_s->dpp, id);
}


int wpas_dpp_bootstrap_remove(struct wpa_supplicant *wpa_s, const char *id)
{
	return dpp_bootstrap_remove(wpa_s->dpp, id);
}


/**
 * wpas_dpp_nfc_uri - Parse and add DPP bootstrapping info from NFC Tag (URI)
 * @wpa_s: Pointer to wpa_supplicant data
 * @cmd: DPP URI read from a NFC Tag (URI NDEF message)
 * Returns: Identifier of the stored info or -1 on failure
 */
int wpas_dpp_nfc_uri(struct wpa_supplicant *wpa_s, const char *cmd)
{
	struct dpp_bootstrap_info *bi;

	bi = dpp_add_nfc_uri(wpa_s->dpp, cmd);
	if (!bi)
		return -1;

	return bi->id;
}


int wpas_dpp_nfc_handover_req(struct wpa_supplicant *wpa_s, const char *cmd)
{
	const char *pos;
	struct dpp_bootstrap_info *peer_bi, *own_bi;

	pos = os_strstr(cmd, " own=");
	if (!pos)
		return -1;
	pos += 5;
	own_bi = dpp_bootstrap_get_id(wpa_s->dpp, atoi(pos));
	if (!own_bi)
		return -1;
	own_bi->nfc_negotiated = 1;

	pos = os_strstr(cmd, " uri=");
	if (!pos)
		return -1;
	pos += 5;
	peer_bi = dpp_add_nfc_uri(wpa_s->dpp, pos);
	if (!peer_bi) {
		wpa_printf(MSG_INFO,
			   "DPP: Failed to parse URI from NFC Handover Request");
		return -1;
	}

	if (dpp_nfc_update_bi(own_bi, peer_bi) < 0)
		return -1;

	return peer_bi->id;
}


int wpas_dpp_nfc_handover_sel(struct wpa_supplicant *wpa_s, const char *cmd)
{
	const char *pos;
	struct dpp_bootstrap_info *peer_bi, *own_bi;

	pos = os_strstr(cmd, " own=");
	if (!pos)
		return -1;
	pos += 5;
	own_bi = dpp_bootstrap_get_id(wpa_s->dpp, atoi(pos));
	if (!own_bi)
		return -1;
	own_bi->nfc_negotiated = 1;

	pos = os_strstr(cmd, " uri=");
	if (!pos)
		return -1;
	pos += 5;
	peer_bi = dpp_add_nfc_uri(wpa_s->dpp, pos);
	if (!peer_bi) {
		wpa_printf(MSG_INFO,
			   "DPP: Failed to parse URI from NFC Handover Select");
		return -1;
	}

	if (peer_bi->curve != own_bi->curve) {
		wpa_printf(MSG_INFO,
			   "DPP: Peer (NFC Handover Selector) used different curve");
		return -1;
	}

	return peer_bi->id;
}


static void wpas_dpp_auth_resp_retry_timeout(void *eloop_ctx, void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;
	struct dpp_authentication *auth = wpa_s->dpp_auth;

	if (!auth || !auth->resp_msg)
		return;

	wpa_printf(MSG_INFO,
		   "DPP: Retry Authentication Response after timeout");
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_TX "dst=" MACSTR
		" freq=%u freq_offset=%u chan=%d type=%d type_str=%s",
		MAC2STR(auth->peer_mac_addr), auth->curr_freq, auth->curr_freq_offset,
		ieee80211_freq_to_display_chan(auth->curr_freq, auth->curr_freq_offset,
					       wpa_s->conf->country),
		DPP_PA_AUTHENTICATION_RESP,
		dpp_pa_frame_type_txt(DPP_PA_AUTHENTICATION_RESP));
	offchannel_send_action(wpa_s, auth->curr_freq, auth->curr_freq_offset,
			       auth->peer_mac_addr, wpa_s->own_addr, broadcast,
			       wpabuf_head(auth->resp_msg),
			       wpabuf_len(auth->resp_msg),
			       500, wpas_dpp_tx_status, 0);
}


static void wpas_dpp_auth_resp_retry(struct wpa_supplicant *wpa_s)
{
	struct dpp_authentication *auth = wpa_s->dpp_auth;
	unsigned int wait_time, max_tries;

	if (!auth || !auth->resp_msg)
		return;

	if (wpa_s->dpp_resp_max_tries)
		max_tries = wpa_s->dpp_resp_max_tries;
	else
		max_tries = 5;
	auth->auth_resp_tries++;
	if (auth->auth_resp_tries >= max_tries) {
		wpa_printf(MSG_INFO, "DPP: No confirm received from initiator - stopping exchange");
		offchannel_send_action_done(wpa_s);
		dpp_session_end(wpa_s, &auth->sess, DPP_RESULT_AUTH_NO_CONFIRM);
		dpp_auth_deinit(wpa_s->dpp_auth);
		wpa_s->dpp_auth = NULL;
		return;
	}

	if (wpa_s->dpp_resp_retry_time)
		wait_time = wpa_s->dpp_resp_retry_time;
	else
		wait_time = 1000;
	if (wpa_s->dpp_tx_chan_change) {
		wpa_s->dpp_tx_chan_change = false;
		if (wait_time > 100)
			wait_time = 100;
	}

	wpa_printf(MSG_INFO,
		   "DPP: Schedule retransmission of Authentication Response frame in %u ms",
		wait_time);
	eloop_cancel_timeout(wpas_dpp_auth_resp_retry_timeout, wpa_s, NULL);
	eloop_register_timeout(wait_time / 1000,
			       (wait_time % 1000) * 1000,
			       wpas_dpp_auth_resp_retry_timeout, wpa_s, NULL);
}


static void wpas_dpp_try_to_connect(struct wpa_supplicant *wpa_s)
{
	wpa_printf(MSG_DEBUG, "DPP: Trying to connect to the new network");
	wpa_s->suitable_network = 0;
	wpa_s->no_suitable_network = 0;
	wpa_s->disconnected = 0;
	wpa_s->reassociate = 1;
	wpa_s->scan_runs = 0;
	wpa_s->normal_scans = 0;
	wpa_supplicant_cancel_sched_scan(wpa_s);
	wpa_supplicant_req_scan(wpa_s, 0, 0);
}


static bool wpas_dpp_in_progress(struct wpa_supplicant *wpa_s)
{
	if (wpa_s->dpp_auth && !wpa_s->dpp_auth->num_conf_obj)
		return true;
	if (wpa_s->dpp_pkex || wpa_s->dpp_listen_freq)
		return true;
#ifdef CONFIG_DPP2
	if (wpa_s->dpp_chirp_bi || wpa_s->dpp_chirp_freq_khz)
		return true;
#endif /* CONFIG_DPP2 */
#ifdef CONFIG_DPP3
	if ((wpa_s->dpp_pb_time.sec || wpa_s->dpp_pb_time.usec) &&
	    !wpa_s->dpp_pb_discovery_done)
		return true;
#endif /* CONFIG_DPP3 */
	return false;
}


static void wpas_dpp_resume_connection(void *eloop_ctx, void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;

	if (wpas_dpp_defer_connection(wpa_s))
		return;
	wpa_printf(MSG_DEBUG, "DPP: Resume connection attempts with a new scan");
	wpa_supplicant_req_scan(wpa_s, 0, 0);
}


/* Defer station mode connection attempts (scans, scheduled scans and
 * associations) while DPP is active, since they need channel changes that can
 * conflict with DPP's (e.g. the driver may refuse a channel change during a
 * scheduled scan). Once DPP is done, connecting resumes with a new scan.
 *
 * This polls rather than calling wpa_supplicant_req_scan() again, because a
 * pending scan request would make chirping postpone its own channel list scan
 * indefinitely (see wpas_dpp_chirp_next()).
 */
bool wpas_dpp_defer_connection(struct wpa_supplicant *wpa_s)
{
	if (wpa_s->wpa_state == WPA_COMPLETED || !wpas_dpp_in_progress(wpa_s))
		return false;

	if (!eloop_is_timeout_registered(wpas_dpp_resume_connection, wpa_s,
					 NULL)) {
		wpa_dbg(wpa_s, MSG_DEBUG,
			"DPP: Delay connection attempts while DPP is in progress");
		eloop_register_timeout(1, 0, wpas_dpp_resume_connection, wpa_s,
				       NULL);
	}
	return true;
}


/* Whether the scan about to run was requested by DPP itself (to build the
 * chirp or push button channel list).
 */
bool wpas_dpp_own_scan(struct wpa_supplicant *wpa_s)
{
#ifdef CONFIG_DPP2
	if (wpa_s->scan_res_handler == wpas_dpp_chirp_scan_res_handler)
		return true;
#endif /* CONFIG_DPP2 */
#ifdef CONFIG_DPP3
	if (wpa_s->scan_res_handler == wpas_dpp_pb_scan_res_handler)
		return true;
#endif /* CONFIG_DPP3 */
	return false;
}


static void wpas_dpp_leave_network(struct wpa_supplicant *wpa_s)
{
	if (wpa_s->wpa_state >= WPA_AUTHENTICATING) {
		wpa_printf(MSG_INFO, "DPP: Disconnect while DPP is in progress");
		wpa_s->own_disconnect_req = 1;
		wpa_supplicant_deauthenticate(wpa_s,
					      WLAN_REASON_DEAUTH_LEAVING);
	}

	/* Regardless of whether it makes sense to deauth, we kick off
	 * a defer_connection to guarantee that we do a scan once any
	 * in progress DPP has finished.
	 */
	wpas_dpp_defer_connection(wpa_s);
}


#ifdef CONFIG_DPP2

static void wpas_dpp_stop_listen_for_tx(struct wpa_supplicant *wpa_s,
					unsigned int freq, unsigned int freq_offset,
					unsigned int wait_time)
{
	struct os_reltime now, res;
	unsigned int remaining;

	if (!wpa_s->dpp_listen_freq)
		return;

	os_get_reltime(&now);
	if (os_reltime_before(&now, &wpa_s->dpp_listen_end)) {
		os_reltime_sub(&wpa_s->dpp_listen_end, &now, &res);
		remaining = res.sec * 1000 + res.usec / 1000;
	} else {
		remaining = 0;
	}
	if (wpa_s->dpp_listen_freq == freq &&
		wpa_s->dpp_listen_freq_offset == freq_offset &&
		remaining > wait_time)
		return;

	wpa_printf(MSG_DEBUG,
		   "DPP: Stop listen on %u.%03u MHz ending in %u ms to allow immediate "
		   "TX on %u.%03u MHz for %u ms",
		   wpa_s->dpp_listen_freq, wpa_s->dpp_listen_freq_offset,
		   remaining, freq, freq_offset, wait_time);
	wpas_dpp_listen_stop(wpa_s);

	/* TODO: Restart listen in some cases after TX? */
}


static void wpas_dpp_conn_status_result_timeout(void *eloop_ctx,
						void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;
	struct dpp_authentication *auth = wpa_s->dpp_auth;
	enum dpp_status_error result;
	bool no_conn_status_requested = (!auth || !auth->conn_status_requested);
#ifndef MM_IOT_DPP_DISABLE_TCP
	no_conn_status_requested &= !dpp_tcp_conn_status_requested(wpa_s->dpp);
#endif

	if (no_conn_status_requested)
		return;

	wpa_printf(MSG_INFO,
		   "DPP: Connection timeout - report Connection Status Result");
	if (wpa_s->suitable_network)
		result = DPP_STATUS_AUTH_FAILURE;
	else if (wpa_s->no_suitable_network)
		result = DPP_STATUS_NO_AP;
	else
		result = 255; /* What to report here for unexpected state? */
	if (wpa_s->wpa_state == WPA_SCANNING)
		wpas_abort_ongoing_scan(wpa_s);
	wpas_dpp_send_conn_status_result(wpa_s, result);
}


static char * wpas_dpp_scan_channel_list(struct wpa_supplicant *wpa_s)
{
	char *str, *end, *pos;
	size_t len;
	unsigned int i;
	u8 last_op_class = 0;
	int res;

	if (!wpa_s->last_scan_freqs || !wpa_s->num_last_scan_freqs)
		return NULL;

	len = wpa_s->num_last_scan_freqs * 8;
	str = os_zalloc(len);
	if (!str)
		return NULL;
	end = str + len;
	pos = str;

	for (i = 0; i < wpa_s->num_last_scan_freqs; i++) {
		enum hostapd_hw_mode mode;
		u8 op_class, channel;

		mode = ieee80211_freq_to_channel_ext(wpa_s->last_scan_freqs[i],
						     0, 0, &op_class, &channel);
		if (mode == NUM_HOSTAPD_MODES)
			continue;
		if (op_class == last_op_class)
			res = os_snprintf(pos, end - pos, ",%d", channel);
		else
			res = os_snprintf(pos, end - pos, "%s%d/%d",
					  pos == str ? "" : ",",
					  op_class, channel);
		if (os_snprintf_error(end - pos, res)) {
			*pos = '\0';
			break;
		}
		pos += res;
		last_op_class = op_class;
	}

	if (pos == str) {
		os_free(str);
		str = NULL;
	}
	return str;
}


void wpas_dpp_send_conn_status_result(struct wpa_supplicant *wpa_s,
				      enum dpp_status_error result)
{
	struct wpabuf *msg;
	const char *channel_list = NULL;
	char *channel_list_buf = NULL;
	struct wpa_ssid *ssid = wpa_s->current_ssid;
	struct dpp_authentication *auth = wpa_s->dpp_auth;
	bool no_conn_status_requested = (!auth || !auth->conn_status_requested);
#ifndef MM_IOT_DPP_DISABLE_TCP
	no_conn_status_requested &= !dpp_tcp_conn_status_requested(wpa_s->dpp);
#endif

	eloop_cancel_timeout(wpas_dpp_conn_status_result_timeout, wpa_s, NULL);

	if (no_conn_status_requested)
		return;

	wpa_printf(MSG_DEBUG, "DPP: Report connection status result %d",
		   result);

	if (result == DPP_STATUS_NO_AP) {
		channel_list_buf = wpas_dpp_scan_channel_list(wpa_s);
		channel_list = channel_list_buf;
	}

	if (!auth || !auth->conn_status_requested) {
#ifndef MM_IOT_DPP_DISABLE_TCP
		dpp_tcp_send_conn_status(wpa_s->dpp, result,
					 ssid ? ssid->ssid :
					 wpa_s->dpp_last_ssid,
					 ssid ? ssid->ssid_len :
					 wpa_s->dpp_last_ssid_len,
					 channel_list);
#endif
		os_free(channel_list_buf);
		return;
	}

	auth->conn_status_requested = 0;

	msg = dpp_build_conn_status_result(auth, result,
					   ssid ? ssid->ssid :
					   wpa_s->dpp_last_ssid,
					   ssid ? ssid->ssid_len :
					   wpa_s->dpp_last_ssid_len,
					   channel_list);
	os_free(channel_list_buf);
	if (!msg) {
		dpp_session_end(wpa_s, &auth->sess,
				DPP_RESULT_FRAME_BUILD_FAILED);
		dpp_auth_deinit(wpa_s->dpp_auth);
		wpa_s->dpp_auth = NULL;
		return;
	}

	wpa_msg(wpa_s, MSG_INFO,
		DPP_EVENT_TX "dst=" MACSTR " freq=%u freq_offset=%u chan=%d type=%d type_str=%s",
		MAC2STR(auth->peer_mac_addr), auth->curr_freq, auth->curr_freq_offset,
		ieee80211_freq_to_display_chan(auth->curr_freq, auth->curr_freq_offset,
					       wpa_s->conf->country),
		DPP_PA_CONNECTION_STATUS_RESULT,
		dpp_pa_frame_type_txt(DPP_PA_CONNECTION_STATUS_RESULT));
	offchannel_send_action(wpa_s, auth->curr_freq, auth->curr_freq_offset,
			       auth->peer_mac_addr, wpa_s->own_addr, broadcast,
			       wpabuf_head(msg), wpabuf_len(msg),
			       500, wpas_dpp_tx_status, 0);
	wpabuf_free(msg);

	/* This exchange will be terminated in the TX status handler */
	auth->remove_on_tx_status = 1;

	return;
}


static void wpas_dpp_connected_timeout(void *eloop_ctx, void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;
	struct dpp_authentication *auth = wpa_s->dpp_auth;
	bool conn_status_requested = (auth && auth->conn_status_requested);
#ifndef MM_IOT_DPP_DISABLE_TCP
	conn_status_requested |= dpp_tcp_conn_status_requested(wpa_s->dpp);
#endif

	if (conn_status_requested)
		wpas_dpp_send_conn_status_result(wpa_s, DPP_STATUS_OK);
}


void wpas_dpp_connected(struct wpa_supplicant *wpa_s)
{
	struct dpp_authentication *auth = wpa_s->dpp_auth;
	bool conn_status_requested = (auth && auth->conn_status_requested);
#ifndef MM_IOT_DPP_DISABLE_TCP
	conn_status_requested |= dpp_tcp_conn_status_requested(wpa_s->dpp);
#endif

	if (conn_status_requested) {
		/* Report connection result from an eloop timeout to avoid delay
		 * to completing all connection completion steps since this
		 * function is called in a middle of the post 4-way handshake
		 * processing. */
		eloop_register_timeout(0, 0, wpas_dpp_connected_timeout,
				       wpa_s, NULL);
	}
}

#endif /* CONFIG_DPP2 */


static void wpas_dpp_drv_wait_timeout(void *eloop_ctx, void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;
	struct dpp_authentication *auth = wpa_s->dpp_auth;

	if (auth && auth->waiting_auth_resp) {
		wpa_printf(MSG_DEBUG,
			   "DPP: Call wpas_dpp_auth_init_next() from %s",
			   __func__);
		wpas_dpp_auth_init_next(wpa_s);
	} else {
		wpa_printf(MSG_DEBUG, "DPP: %s, but no waiting_auth_resp",
			   __func__);
	}
}


static void wpas_dpp_neg_freq_timeout(void *eloop_ctx, void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;
	struct dpp_authentication *auth = wpa_s->dpp_auth;

	if (!wpa_s->dpp_listen_on_tx_expire || !auth || !auth->neg_freq)
		return;

	wpa_printf(MSG_DEBUG,
		   "DPP: Start listen on neg_freq %u.%03u MHz based on timeout for TX wait expiration",
		   auth->neg_freq, auth->neg_freq_offset);
	wpas_dpp_listen_start(wpa_s, auth->neg_freq, auth->neg_freq_offset);
}


static void wpas_dpp_tx_status(struct wpa_supplicant *wpa_s,
			       unsigned int freq, unsigned int freq_offset,
			       const u8 *dst,
			       const u8 *src, const u8 *bssid,
			       const u8 *data, size_t data_len,
			       enum offchannel_send_action_result result)
{
	const char *res_txt;
	struct dpp_authentication *auth = wpa_s->dpp_auth;
	struct dpp_session *sess;
	u8 pa_type = data_len > 7 ? data[7] : 0xff;

	res_txt = result == OFFCHANNEL_SEND_ACTION_SUCCESS ? "SUCCESS" :
		(result == OFFCHANNEL_SEND_ACTION_NO_ACK ? "no-ACK" :
		 "FAILED");
	wpa_printf(MSG_DEBUG, "DPP: TX status: freq=%u freq_offset=%u"
		   " dst=" MACSTR " result=%s",
		   freq, freq_offset, MAC2STR(dst), res_txt);
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_TX_STATUS "dst=" MACSTR
		" freq=%u freq_offset=%u chan=%d result=%s",
		MAC2STR(dst), freq, freq_offset,
		ieee80211_freq_to_display_chan(freq, freq_offset, wpa_s->conf->country),
		res_txt);

	sess = wpas_dpp_frame_sess(wpa_s, dst, pa_type);
	dpp_session_note_tx(sess, dst, wpas_dpp_sess_freq_khz(freq, freq_offset),
			     wpas_dpp_tx_status_to_session(result),
			     wpa_s->conf->country);

	if (!wpa_s->dpp_auth) {
		wpa_printf(MSG_DEBUG,
			   "DPP: Ignore TX status since there is no ongoing authentication exchange");
		return;
	}

	if (auth->conf_result_pending_tx) {
		auth->conf_result_pending_tx = 0;
		/* Report success regardless of whether we successfully transmitted,
		 * since from our perspective we got everything we needed
		 * (even though the other side will fail).
		 */
		MORSE_DPP_EVT_CALL_NOARGS(MORSE_DPP_EVT_CONF_RESULT_TX);
		dpp_session_end(wpa_s, &auth->sess, DPP_RESULT_SUCCESS);
	}

#ifdef CONFIG_DPP2
	if (auth->connect_on_tx_status) {
		auth->connect_on_tx_status = 0;
		wpa_printf(MSG_DEBUG,
			   "DPP: Try to connect after completed configuration result");
		wpas_dpp_try_to_connect(wpa_s);
		if (auth->conn_status_requested) {
			wpa_printf(MSG_DEBUG,
				   "DPP: Start 15 second timeout for reporting connection status result");
			eloop_cancel_timeout(
				wpas_dpp_conn_status_result_timeout,
				wpa_s, NULL);
			eloop_register_timeout(
				15, 0, wpas_dpp_conn_status_result_timeout,
				wpa_s, NULL);
		} else {
			dpp_session_end(wpa_s, &auth->sess, DPP_RESULT_SUCCESS);
			dpp_auth_deinit(wpa_s->dpp_auth);
			wpa_s->dpp_auth = NULL;
		}
		return;
	}
#endif /* CONFIG_DPP2 */

	if (wpa_s->dpp_auth->remove_on_tx_status) {
		wpa_printf(MSG_DEBUG,
			   "DPP: Terminate authentication exchange due to a request to do so on TX status");
		eloop_cancel_timeout(wpas_dpp_init_timeout, wpa_s, NULL);
		eloop_cancel_timeout(wpas_dpp_reply_wait_timeout, wpa_s, NULL);
		eloop_cancel_timeout(wpas_dpp_auth_conf_wait_timeout, wpa_s,
				     NULL);
		eloop_cancel_timeout(wpas_dpp_auth_resp_retry_timeout, wpa_s,
				     NULL);
#ifdef CONFIG_DPP2
		eloop_cancel_timeout(wpas_dpp_reconfig_reply_wait_timeout,
				     wpa_s, NULL);
#endif /* CONFIG_DPP2 */
		offchannel_send_action_done(wpa_s);
		dpp_session_end(wpa_s, &auth->sess,
				dpp_session_stall_reason(&auth->sess));
		dpp_auth_deinit(wpa_s->dpp_auth);
		wpa_s->dpp_auth = NULL;
		return;
	}

	if (wpa_s->dpp_auth_ok_on_ack)
		wpas_dpp_auth_success(wpa_s, 1);

	if (!is_broadcast_ether_addr(dst) &&
	    result != OFFCHANNEL_SEND_ACTION_SUCCESS) {
		wpa_printf(MSG_DEBUG,
			   "DPP: Unicast DPP Action frame was not ACKed");
		if (auth->waiting_auth_resp) {
			/* In case of DPP Authentication Request frame, move to
			 * the next channel immediately. */
			offchannel_send_action_done(wpa_s);
			/* Call wpas_dpp_auth_init_next(wpa_s) from driver event
			 * notifying frame wait was completed or from eloop
			 * timeout. */
			eloop_register_timeout(0, 10000,
					       wpas_dpp_drv_wait_timeout,
					       wpa_s, NULL);
			return;
		}
		if (auth->waiting_auth_conf) {
			wpas_dpp_auth_resp_retry(wpa_s);
			return;
		}
	}

	if (auth->waiting_auth_conf) {
		MORSE_DPP_EVT_CALL_NOARGS(MORSE_DPP_EVT_AUTH_RESP_TX);
	}

	if (auth->waiting_auth_conf &&
	    auth->auth_resp_status == DPP_STATUS_OK) {
		/* Make sure we do not get stuck waiting for Auth Confirm
		 * indefinitely after successfully transmitted Auth Response to
		 * allow new authentication exchanges to be started. */
		eloop_cancel_timeout(wpas_dpp_auth_conf_wait_timeout, wpa_s,
				     NULL);
		eloop_register_timeout(1, 0, wpas_dpp_auth_conf_wait_timeout,
				       wpa_s, NULL);
	}

	if (!is_broadcast_ether_addr(dst) && auth->waiting_auth_resp &&
	    result == OFFCHANNEL_SEND_ACTION_SUCCESS) {
		/* Allow timeout handling to stop iteration if no response is
		 * received from a peer that has ACKed a request. */
		auth->auth_req_ack = 1;
	}

	if (!wpa_s->dpp_auth_ok_on_ack && wpa_s->dpp_auth->neg_freq > 0 &&
	    wpa_s->dpp_auth->curr_freq != wpa_s->dpp_auth->neg_freq) {
		wpa_printf(MSG_DEBUG,
			   "DPP: Move from curr_freq %u MHz to neg_freq %u MHz for response",
			   wpa_s->dpp_auth->curr_freq,
			   wpa_s->dpp_auth->neg_freq);
		offchannel_send_action_done(wpa_s);
		wpa_s->dpp_listen_on_tx_expire = true;
		eloop_register_timeout(0, 100000, wpas_dpp_neg_freq_timeout,
				       wpa_s, NULL);
	}

	if (wpa_s->dpp_auth_ok_on_ack)
		wpa_s->dpp_auth_ok_on_ack = 0;
}


static void wpas_dpp_reply_wait_timeout(void *eloop_ctx, void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;
	struct dpp_authentication *auth = wpa_s->dpp_auth;
	unsigned int freq, freq_offset;
	struct os_reltime now, diff;
	unsigned int wait_time, diff_ms;

	if (!auth || !auth->waiting_auth_resp)
		return;

	wait_time = wpa_s->dpp_resp_wait_time ?
		wpa_s->dpp_resp_wait_time : 2000;
	os_get_reltime(&now);
	os_reltime_sub(&now, &wpa_s->dpp_last_init, &diff);
	diff_ms = diff.sec * 1000 + diff.usec / 1000;
	wpa_printf(MSG_DEBUG,
		   "DPP: Reply wait timeout - wait_time=%u diff_ms=%u",
		   wait_time, diff_ms);

	if (auth->auth_req_ack && diff_ms >= wait_time) {
		/* Peer ACK'ed Authentication Request frame, but did not reply
		 * with Authentication Response frame within two seconds. */
		wpa_printf(MSG_INFO,
			   "DPP: No response received from responder - stopping initiation attempt");
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_AUTH_INIT_FAILED);
		MORSE_DPP_EVT_CALL(MORSE_DPP_EVT_AUTH_FAILURE, auth_failure,
				   .reason = MORSE_DPP_AUTH_FAILURE_NO_RESPONSE);
		dpp_session_end(wpa_s, &auth->sess,
				DPP_RESULT_AUTH_NO_RESPONSE);
		offchannel_send_action_done(wpa_s);
		wpas_dpp_listen_stop(wpa_s);
		dpp_auth_deinit(auth);
		wpa_s->dpp_auth = NULL;
		return;
	}

	if (diff_ms >= wait_time) {
		/* Authentication Request frame was not ACK'ed and no reply
		 * was receiving within two seconds. */
		wpa_printf(MSG_DEBUG,
			   "DPP: Continue Initiator channel iteration");
		offchannel_send_action_done(wpa_s);
		wpas_dpp_listen_stop(wpa_s);
		wpas_dpp_auth_init_next(wpa_s);
		return;
	}

	/* Driver did not support 2000 ms long wait_time with TX command, so
	 * schedule listen operation to continue waiting for the response.
	 *
	 * DPP listen operations continue until stopped, so simply schedule a
	 * new call to this function at the point when the two second reply
	 * wait has expired. */
	wait_time -= diff_ms;

	freq = auth->curr_freq;
	freq_offset = auth->curr_freq_offset;
	if (auth->neg_freq > 0) {
		freq = auth->neg_freq;
		freq_offset = auth->neg_freq_offset;
	}
	wpa_printf(MSG_DEBUG,
		   "DPP: Continue reply wait on channel %u.%03u MHz for %u ms",
		   freq, freq_offset, wait_time);
	wpa_s->dpp_in_response_listen = 1;
	wpas_dpp_listen_start(wpa_s, freq, freq_offset);

	eloop_register_timeout(wait_time / 1000, (wait_time % 1000) * 1000,
			       wpas_dpp_reply_wait_timeout, wpa_s, NULL);
}


static void wpas_dpp_auth_conf_wait_timeout(void *eloop_ctx, void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;
	struct dpp_authentication *auth = wpa_s->dpp_auth;

	if (!auth || !auth->waiting_auth_conf)
		return;

	wpa_printf(MSG_DEBUG,
		   "DPP: Terminate authentication exchange due to Auth Confirm timeout");
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_FAIL "No Auth Confirm received");
	MORSE_DPP_EVT_CALL(MORSE_DPP_EVT_AUTH_FAILURE, auth_failure,
			   .reason = MORSE_DPP_AUTH_FAILURE_NO_CONFIRM);
	dpp_session_end(wpa_s, &auth->sess, DPP_RESULT_AUTH_NO_CONFIRM);
	offchannel_send_action_done(wpa_s);
	dpp_auth_deinit(auth);
	wpa_s->dpp_auth = NULL;
}


static void wpas_dpp_set_testing_options(struct wpa_supplicant *wpa_s,
					 struct dpp_authentication *auth)
{
#ifdef CONFIG_TESTING_OPTIONS
	if (wpa_s->dpp_config_obj_override)
		auth->config_obj_override =
			os_strdup(wpa_s->dpp_config_obj_override);
	if (wpa_s->dpp_discovery_override)
		auth->discovery_override =
			os_strdup(wpa_s->dpp_discovery_override);
	if (wpa_s->dpp_groups_override)
		auth->groups_override =
			os_strdup(wpa_s->dpp_groups_override);
	auth->ignore_netaccesskey_mismatch =
		wpa_s->dpp_ignore_netaccesskey_mismatch;
#endif /* CONFIG_TESTING_OPTIONS */
}


static void wpas_dpp_init_timeout(void *eloop_ctx, void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;

	if (!wpa_s->dpp_auth)
		return;
	wpa_printf(MSG_INFO, "DPP: Retry initiation after timeout");
	wpas_dpp_auth_init_next(wpa_s);
}


static int wpas_dpp_auth_init_next(struct wpa_supplicant *wpa_s)
{
	struct dpp_authentication *auth = wpa_s->dpp_auth;
	const u8 *dst;
	unsigned int wait_time, max_wait_time, freq, max_tries, used;
	struct os_reltime now, diff;

	eloop_cancel_timeout(wpas_dpp_drv_wait_timeout, wpa_s, NULL);

	wpa_s->dpp_in_response_listen = 0;
	if (!auth)
		return -1;

	if (auth->freq_idx == 0)
		os_get_reltime(&wpa_s->dpp_init_iter_start);

	if (auth->freq_idx >= auth->num_freq) {
		auth->num_freq_iters++;
		if (wpa_s->dpp_init_max_tries)
			max_tries = wpa_s->dpp_init_max_tries;
		else
			max_tries = 5;
		if (auth->num_freq_iters >= max_tries || auth->auth_req_ack) {
			wpa_printf(MSG_INFO,
				   "DPP: No response received from responder - stopping initiation attempt");
			wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_AUTH_INIT_FAILED);
			MORSE_DPP_EVT_CALL(MORSE_DPP_EVT_AUTH_FAILURE, auth_failure,
					   .reason = MORSE_DPP_AUTH_FAILURE_INIT_FAILED);
			dpp_session_end(wpa_s, &auth->sess,
					DPP_RESULT_AUTH_INIT_FAILED);
			eloop_cancel_timeout(wpas_dpp_reply_wait_timeout,
					     wpa_s, NULL);
			offchannel_send_action_done(wpa_s);
			dpp_auth_deinit(wpa_s->dpp_auth);
			wpa_s->dpp_auth = NULL;
			return -1;
		}
		auth->freq_idx = 0;
		eloop_cancel_timeout(wpas_dpp_init_timeout, wpa_s, NULL);
		if (wpa_s->dpp_init_retry_time)
			wait_time = wpa_s->dpp_init_retry_time;
		else
			wait_time = 10000;
		os_get_reltime(&now);
		os_reltime_sub(&now, &wpa_s->dpp_init_iter_start, &diff);
		used = diff.sec * 1000 + diff.usec / 1000;
		if (used > wait_time)
			wait_time = 0;
		else
			wait_time -= used;
		wpa_printf(MSG_INFO, "DPP: Next init attempt in %u ms",
			   wait_time);
		eloop_register_timeout(wait_time / 1000,
				       (wait_time % 1000) * 1000,
				       wpas_dpp_init_timeout, wpa_s,
				       NULL);
		return 0;
	}
	freq = auth->freq[auth->freq_idx++];
	auth->curr_freq = freq;
	auth->curr_freq_offset = 0;

	if (!is_zero_ether_addr(auth->peer_mac_addr))
		dst = auth->peer_mac_addr;
	else if (is_zero_ether_addr(auth->peer_bi->mac_addr))
		dst = broadcast;
	else
		dst = auth->peer_bi->mac_addr;
	wpa_s->dpp_auth_ok_on_ack = 0;
	eloop_cancel_timeout(wpas_dpp_reply_wait_timeout, wpa_s, NULL);
	wait_time = wpa_s->max_remain_on_chan;
	max_wait_time = wpa_s->dpp_resp_wait_time ?
		wpa_s->dpp_resp_wait_time : 2000;
	if (wait_time > max_wait_time)
		wait_time = max_wait_time;
	wait_time += 10; /* give the driver some extra time to complete */
	eloop_register_timeout(wait_time / 1000, (wait_time % 1000) * 1000,
			       wpas_dpp_reply_wait_timeout,
			       wpa_s, NULL);
	wait_time -= 10;
	if (auth->neg_freq > 0 && freq != auth->neg_freq) {
		wpa_printf(MSG_DEBUG,
			   "DPP: Initiate on %u MHz and move to neg_freq %u MHz for response",
			   freq, auth->neg_freq);
	}
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_TX "dst=" MACSTR " freq=%u chan=%d type=%d type_str=%s",
		MAC2STR(dst), freq,
		ieee80211_freq_to_display_chan(freq, 0, wpa_s->conf->country),
		DPP_PA_AUTHENTICATION_REQ,
		dpp_pa_frame_type_txt(DPP_PA_AUTHENTICATION_REQ));
	auth->auth_req_ack = 0;
	os_get_reltime(&wpa_s->dpp_last_init);
	return offchannel_send_action(wpa_s, freq, 0, dst,
				      wpa_s->own_addr, broadcast,
				      wpabuf_head(auth->req_msg),
				      wpabuf_len(auth->req_msg),
				      wait_time, wpas_dpp_tx_status, 0);
}


int wpas_dpp_auth_init(struct wpa_supplicant *wpa_s, const char *cmd)
{
	const char *pos;
	struct dpp_bootstrap_info *peer_bi, *own_bi = NULL;
	struct dpp_authentication *auth;
	u8 allowed_roles = DPP_CAPAB_CONFIGURATOR;
	unsigned int neg_freq = 0;
	int tcp = 0;
#ifdef CONFIG_DPP2
	int tcp_port = DPP_TCP_PORT;
	struct hostapd_ip_addr ipaddr;
	char *addr;
#endif /* CONFIG_DPP2 */

	wpa_s->dpp_gas_client = 0;
	wpa_s->dpp_gas_server = 0;

	pos = os_strstr(cmd, " peer=");
	if (!pos)
		return -1;
	pos += 6;
	peer_bi = dpp_bootstrap_get_id(wpa_s->dpp, atoi(pos));
	if (!peer_bi) {
		wpa_printf(MSG_INFO,
			   "DPP: Could not find bootstrapping info for the identified peer");
		return -1;
	}

#if defined(CONFIG_DPP2) && !defined(MM_IOT_DPP_DISABLE_TCP)
	pos = os_strstr(cmd, " tcp_port=");
	if (pos) {
		pos += 10;
		tcp_port = atoi(pos);
	}

	addr = get_param(cmd, " tcp_addr=");
	if (addr && os_strcmp(addr, "from-uri") == 0) {
		os_free(addr);
		if (!peer_bi->host) {
			wpa_printf(MSG_INFO,
				   "DPP: TCP address not available in peer URI");
			return -1;
		}
		tcp = 1;
		os_memcpy(&ipaddr, peer_bi->host, sizeof(ipaddr));
		tcp_port = peer_bi->port;
	} else if (addr) {
		int res;

		res = hostapd_parse_ip_addr(addr, &ipaddr);
		os_free(addr);
		if (res)
			return -1;
		tcp = 1;
	}
#endif /* CONFIG_DPP2 */

	pos = os_strstr(cmd, " own=");
	if (pos) {
		pos += 5;
		own_bi = dpp_bootstrap_get_id(wpa_s->dpp, atoi(pos));
		if (!own_bi) {
			wpa_printf(MSG_INFO,
				   "DPP: Could not find bootstrapping info for the identified local entry");
			return -1;
		}

		if (peer_bi->curve != own_bi->curve) {
			wpa_printf(MSG_INFO,
				   "DPP: Mismatching curves in bootstrapping info (peer=%s own=%s)",
				   peer_bi->curve->name, own_bi->curve->name);
			return -1;
		}
	}

	pos = os_strstr(cmd, " role=");
	if (pos) {
		pos += 6;
		if (os_strncmp(pos, "configurator", 12) == 0)
			allowed_roles = DPP_CAPAB_CONFIGURATOR;
		else if (os_strncmp(pos, "enrollee", 8) == 0)
			allowed_roles = DPP_CAPAB_ENROLLEE;
		else if (os_strncmp(pos, "either", 6) == 0)
			allowed_roles = DPP_CAPAB_CONFIGURATOR |
				DPP_CAPAB_ENROLLEE;
		else
			goto fail;
	}

	pos = os_strstr(cmd, " netrole=");
	if (pos) {
		pos += 9;
		if (os_strncmp(pos, "ap", 2) == 0)
			wpa_s->dpp_netrole = DPP_NETROLE_AP;
		else if (os_strncmp(pos, "configurator", 12) == 0)
			wpa_s->dpp_netrole = DPP_NETROLE_CONFIGURATOR;
		else
			wpa_s->dpp_netrole = DPP_NETROLE_STA;
	} else {
		wpa_s->dpp_netrole = DPP_NETROLE_STA;
	}

	pos = os_strstr(cmd, " neg_freq=");
	if (pos)
		neg_freq = atoi(pos + 10);

	if (!tcp && wpa_s->dpp_auth) {
		eloop_cancel_timeout(wpas_dpp_init_timeout, wpa_s, NULL);
		eloop_cancel_timeout(wpas_dpp_reply_wait_timeout, wpa_s, NULL);
		eloop_cancel_timeout(wpas_dpp_auth_conf_wait_timeout, wpa_s,
				     NULL);
		eloop_cancel_timeout(wpas_dpp_auth_resp_retry_timeout, wpa_s,
				     NULL);
#ifdef CONFIG_DPP2
		eloop_cancel_timeout(wpas_dpp_reconfig_reply_wait_timeout,
				     wpa_s, NULL);
#endif /* CONFIG_DPP2 */
		offchannel_send_action_done(wpa_s);
		dpp_session_end(wpa_s, &wpa_s->dpp_auth->sess,
				DPP_RESULT_REPLACED_BY_AUTH);
		dpp_auth_deinit(wpa_s->dpp_auth);
		wpa_s->dpp_auth = NULL;
	}

	auth = dpp_auth_init(wpa_s->dpp, wpa_s, peer_bi, own_bi, allowed_roles,
			     neg_freq, wpa_s->hw.modes, wpa_s->hw.num_modes);
	if (!auth)
		goto fail;
	wpas_dpp_set_testing_options(wpa_s, auth);
	if (dpp_set_configurator(auth, cmd) < 0) {
		dpp_auth_deinit(auth);
		goto fail;
	}

	auth->neg_freq = neg_freq;

	if (!is_zero_ether_addr(peer_bi->mac_addr))
		os_memcpy(auth->peer_mac_addr, peer_bi->mac_addr, ETH_ALEN);

	if (!dpp_session_adopt(wpa_s, &auth->sess, &wpa_s->dpp_handover_sess,
			       auth->peer_mac_addr))
		dpp_session_begin(wpa_s, &auth->sess,
				  tcp ? DPP_METHOD_TCP :
				  dpp_bootstrap_session_method(peer_bi),
				  auth->configurator ? DPP_ROLE_CONFIGURATOR :
				  DPP_ROLE_ENROLLEE);
	dpp_session_note_peer(&auth->sess, auth->peer_mac_addr);
	dpp_session_note_bootstrap_id_peer(&auth->sess, peer_bi->id);
	if (own_bi)
		dpp_session_note_bootstrap_id_own(&auth->sess, own_bi->id);

#ifdef CONFIG_DPP2
	if (tcp)
		return dpp_tcp_init(wpa_s->dpp, auth, &ipaddr, tcp_port,
				    wpa_s->conf->dpp_name, DPP_NETROLE_STA,
				    wpa_s->conf->dpp_mud_url,
				    wpa_s->conf->dpp_extra_conf_req_name,
				    wpa_s->conf->dpp_extra_conf_req_value,
				    wpa_s, wpa_s, wpas_dpp_process_conf_obj,
				    wpas_dpp_tcp_msg_sent);
#endif /* CONFIG_DPP2 */

	wpa_s->dpp_auth = auth;
	return wpas_dpp_auth_init_next(wpa_s);
fail:
	return -1;
}


struct wpas_dpp_listen_work {
	unsigned int freq;
	unsigned int freq_offset;
	unsigned int duration;
	struct wpabuf *probe_resp_ie;
};


static void wpas_dpp_listen_work_free(struct wpas_dpp_listen_work *lwork)
{
	if (!lwork)
		return;
	os_free(lwork);
}


static void wpas_dpp_listen_work_done(struct wpa_supplicant *wpa_s)
{
	struct wpas_dpp_listen_work *lwork;

	if (!wpa_s->dpp_listen_work)
		return;

	lwork = wpa_s->dpp_listen_work->ctx;
	wpas_dpp_listen_work_free(lwork);
	radio_work_done(wpa_s->dpp_listen_work);
	wpa_s->dpp_listen_work = NULL;
}


static void dpp_start_listen_cb(struct wpa_radio_work *work, int deinit)
{
	struct wpa_supplicant *wpa_s = work->wpa_s;
	struct wpas_dpp_listen_work *lwork = work->ctx;

	if (deinit) {
		if (work->started) {
			wpa_s->dpp_listen_work = NULL;
			wpas_dpp_listen_stop(wpa_s);
		}
		wpas_dpp_listen_work_free(lwork);
		return;
	}

	wpa_s->dpp_listen_work = work;

	wpa_s->dpp_pending_listen_freq = lwork->freq;
	wpa_s->dpp_pending_listen_freq_offset = lwork->freq_offset;

	if (wpa_drv_remain_on_channel(wpa_s, lwork->freq, lwork->freq_offset,
				      wpa_s->max_remain_on_chan) < 0) {
		wpa_printf(MSG_INFO,
			   "DPP: Failed to request the driver to remain on channel (%u MHz) for listen",
			   lwork->freq);
		wpa_s->dpp_listen_freq = 0;
		wpa_s->dpp_listen_freq_offset = 0;
		wpas_dpp_listen_work_done(wpa_s);
		wpa_s->dpp_pending_listen_freq = 0;
		wpa_s->dpp_pending_listen_freq_offset = 0;
		return;
	}
	wpa_s->off_channel_freq = 0;
	wpa_s->roc_waiting_drv_freq = lwork->freq;
	wpa_s->roc_waiting_drv_freq_offset = lwork->freq_offset;
	wpa_drv_dpp_listen(wpa_s, true);
	wpa_s->dpp_tx_auth_resp_on_roc_stop = false;
	wpa_s->dpp_tx_chan_change = false;
}


static int wpas_dpp_listen_start(struct wpa_supplicant *wpa_s,
				 unsigned int freq, unsigned int freq_offset)
{
	struct wpas_dpp_listen_work *lwork;

	if (wpa_s->dpp_listen_work) {
		wpa_printf(MSG_DEBUG,
			   "DPP: Reject start_listen since dpp_listen_work already exists");
		return -1;
	}

	if (wpa_s->dpp_listen_freq)
		wpas_dpp_listen_stop(wpa_s);
	wpa_s->dpp_listen_freq = freq;
	wpa_s->dpp_listen_freq_offset = freq_offset;

	lwork = os_zalloc(sizeof(*lwork));
	if (!lwork)
		return -1;
	lwork->freq = freq;
	lwork->freq_offset = freq_offset;

	if (radio_add_work(wpa_s, freq, freq_offset, "dpp-listen", 0,
			   dpp_start_listen_cb, lwork) < 0) {
		wpas_dpp_listen_work_free(lwork);
		return -1;
	}

	return 0;
}


int wpas_dpp_listen(struct wpa_supplicant *wpa_s, const char *cmd)
{
	int freq;

	freq = atoi(cmd);
	if (freq <= 0)
		return -1;

	if (os_strstr(cmd, " role=configurator"))
		wpa_s->dpp_allowed_roles = DPP_CAPAB_CONFIGURATOR;
	else if (os_strstr(cmd, " role=enrollee"))
		wpa_s->dpp_allowed_roles = DPP_CAPAB_ENROLLEE;
	else
		wpa_s->dpp_allowed_roles = DPP_CAPAB_CONFIGURATOR |
			DPP_CAPAB_ENROLLEE;
	wpa_s->dpp_qr_mutual = os_strstr(cmd, " qr=mutual") != NULL;
	if (os_strstr(cmd, " netrole=ap"))
		wpa_s->dpp_netrole = DPP_NETROLE_AP;
	else if (os_strstr(cmd, " netrole=configurator"))
		wpa_s->dpp_netrole = DPP_NETROLE_CONFIGURATOR;
	else
		wpa_s->dpp_netrole = DPP_NETROLE_STA;
	if (wpa_s->dpp_listen_freq == (unsigned int) freq) {
		wpa_printf(MSG_DEBUG, "DPP: Already listening on %u MHz",
			   freq);
		return 0;
	}

	return wpas_dpp_listen_start(wpa_s, freq, 0);
}


void wpas_dpp_listen_stop(struct wpa_supplicant *wpa_s)
{
	wpa_s->dpp_in_response_listen = 0;
	if (!wpa_s->dpp_listen_freq)
		return;

	wpa_printf(MSG_DEBUG, "DPP: Stop listen on %u MHz",
		   wpa_s->dpp_listen_freq);
	wpa_drv_cancel_remain_on_channel(wpa_s);
	wpa_drv_dpp_listen(wpa_s, false);
	wpa_s->dpp_listen_freq = 0;
	wpa_s->dpp_listen_freq_offset = 0;
	wpas_dpp_listen_work_done(wpa_s);
	radio_remove_works(wpa_s, "dpp-listen", 0);
}


void wpas_dpp_remain_on_channel_cb(struct wpa_supplicant *wpa_s,
				   unsigned int freq, unsigned int freq_offset,
				   unsigned int duration)
{
	if (wpa_s->dpp_listen_freq != freq || wpa_s->dpp_listen_freq_offset != freq_offset)
		return;

	wpa_printf(MSG_DEBUG,
		   "DPP: Remain-on-channel started for listen on %u MHz for %u ms",
		   freq, duration);
	os_get_reltime(&wpa_s->dpp_listen_end);
	wpa_s->dpp_listen_end.usec += duration * 1000;
	while (wpa_s->dpp_listen_end.usec >= 1000000) {
		wpa_s->dpp_listen_end.sec++;
		wpa_s->dpp_listen_end.usec -= 1000000;
	}
}


static void wpas_dpp_tx_auth_resp(struct wpa_supplicant *wpa_s)
{
	struct dpp_authentication *auth = wpa_s->dpp_auth;

	if (!auth)
		return;

	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_TX "dst=" MACSTR
		" freq=%u freq_offset=%u chan=%d type=%d type_str=%s",
		MAC2STR(auth->peer_mac_addr), auth->curr_freq, auth->curr_freq_offset,
		ieee80211_freq_to_display_chan(auth->curr_freq, auth->curr_freq_offset,
					       wpa_s->conf->country),
		DPP_PA_AUTHENTICATION_RESP,
		dpp_pa_frame_type_txt(DPP_PA_AUTHENTICATION_RESP));
	offchannel_send_action(wpa_s, auth->curr_freq, auth->curr_freq_offset,
			       auth->peer_mac_addr, wpa_s->own_addr, broadcast,
			       wpabuf_head(auth->resp_msg),
			       wpabuf_len(auth->resp_msg),
			       500, wpas_dpp_tx_status, 0);
}


static void wpas_dpp_tx_auth_resp_roc_timeout(void *eloop_ctx,
					      void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;
	struct dpp_authentication *auth = wpa_s->dpp_auth;

	if (!auth || !wpa_s->dpp_tx_auth_resp_on_roc_stop)
		return;

	wpa_s->dpp_tx_auth_resp_on_roc_stop = false;
	wpa_s->dpp_tx_chan_change = true;
	wpa_printf(MSG_DEBUG,
		   "DPP: Send postponed Authentication Response on remain-on-channel termination timeout");
	wpas_dpp_tx_auth_resp(wpa_s);
}


void wpas_dpp_cancel_remain_on_channel_cb(struct wpa_supplicant *wpa_s,
					  unsigned int freq)
{
	wpa_printf(MSG_DEBUG, "DPP: Remain on channel cancel for %u MHz", freq);
	wpas_dpp_listen_work_done(wpa_s);

	if (wpa_s->dpp_auth && wpa_s->dpp_tx_auth_resp_on_roc_stop) {
		eloop_cancel_timeout(wpas_dpp_tx_auth_resp_roc_timeout,
				     wpa_s, NULL);
		wpa_s->dpp_tx_auth_resp_on_roc_stop = false;
		wpa_s->dpp_tx_chan_change = true;
		wpa_printf(MSG_DEBUG,
			   "DPP: Send postponed Authentication Response on remain-on-channel termination");
		wpas_dpp_tx_auth_resp(wpa_s);
		return;
	}

	if (wpa_s->dpp_auth && wpa_s->dpp_in_response_listen) {
		unsigned int new_freq;
		unsigned int new_freq_offset;

		/* Continue listen with a new remain-on-channel */
		if (wpa_s->dpp_auth->neg_freq > 0) {
			new_freq = wpa_s->dpp_auth->neg_freq;
			new_freq_offset = wpa_s->dpp_auth->neg_freq_offset;
		} else {
			new_freq = wpa_s->dpp_auth->curr_freq;
			new_freq_offset = wpa_s->dpp_auth->curr_freq_offset;
		}
		wpa_printf(MSG_DEBUG,
			   "DPP: Continue wait on %u.%03u MHz for the ongoing DPP provisioning session",
			   new_freq, new_freq_offset);
		wpas_dpp_listen_start(wpa_s, new_freq, new_freq_offset);
		return;
	}

	if (wpa_s->dpp_listen_freq) {
		/* Continue listen with a new remain-on-channel */
		wpas_dpp_listen_start(wpa_s, wpa_s->dpp_listen_freq, wpa_s->dpp_listen_freq_offset);
	}
}


/* Ends whichever of dpp_handover_sess / dpp_chirp_sess this peer's frame
 * actually belongs to (bound to this peer, or still unbound), if any.
 * Used when giving up on an incoming Authentication Request so that a
 * pending PKEX/chirp outcome that led up to it is not left unreported.
 */
static void wpas_dpp_end_pending_sess(struct wpa_supplicant *wpa_s,
				      const u8 *peer, enum dpp_result result)
{
	struct dpp_session tmp;

	os_memset(&tmp, 0, sizeof(tmp));
	if (dpp_session_adopt(wpa_s, &tmp, &wpa_s->dpp_handover_sess, peer) ||
	    dpp_session_adopt(wpa_s, &tmp, &wpa_s->dpp_chirp_sess, peer))
		dpp_session_end(wpa_s, &tmp, result);
}


static void wpas_dpp_rx_auth_req(struct wpa_supplicant *wpa_s, const u8 *src,
				 const u8 *hdr, const u8 *buf, size_t len,
				 unsigned int freq, unsigned int freq_offset)
{
	const u8 *r_bootstrap, *i_bootstrap;
	u16 r_bootstrap_len, i_bootstrap_len;
	struct dpp_bootstrap_info *own_bi = NULL, *peer_bi = NULL;

	if (!wpa_s->dpp)
		return;

	wpa_printf(MSG_DEBUG, "DPP: Authentication Request from " MACSTR,
		   MAC2STR(src));

#ifdef CONFIG_DPP2
	wpas_dpp_chirp_stop(wpa_s);
#endif /* CONFIG_DPP2 */

	r_bootstrap = dpp_get_attr(buf, len, DPP_ATTR_R_BOOTSTRAP_KEY_HASH,
				   &r_bootstrap_len);
	if (!r_bootstrap || r_bootstrap_len != SHA256_MAC_LEN) {
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_FAIL
			"Missing or invalid required Responder Bootstrapping Key Hash attribute");
		return;
	}
	wpa_hexdump(MSG_MSGDUMP, "DPP: Responder Bootstrapping Key Hash",
		    r_bootstrap, r_bootstrap_len);

	i_bootstrap = dpp_get_attr(buf, len, DPP_ATTR_I_BOOTSTRAP_KEY_HASH,
				   &i_bootstrap_len);
	if (!i_bootstrap || i_bootstrap_len != SHA256_MAC_LEN) {
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_FAIL
			"Missing or invalid required Initiator Bootstrapping Key Hash attribute");
		return;
	}
	wpa_hexdump(MSG_MSGDUMP, "DPP: Initiator Bootstrapping Key Hash",
		    i_bootstrap, i_bootstrap_len);

	/* Try to find own and peer bootstrapping key matches based on the
	 * received hash values */
	dpp_bootstrap_find_pair(wpa_s->dpp, i_bootstrap, r_bootstrap,
				&own_bi, &peer_bi);
	if (!own_bi) {
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_FAIL
			"No matching own bootstrapping key found - ignore message");
		return;
	}

	if (own_bi->type == DPP_BOOTSTRAP_PKEX) {
		if ((!peer_bi || peer_bi->type != DPP_BOOTSTRAP_PKEX) &&
		    wpa_s->dpp_pkex_wait_auth_req && wpa_s->dpp_pkex &&
		    !wpa_s->dpp_pkex->initiator &&
		    !memcmp(src, wpa_s->dpp_pkex->peer_mac, ETH_ALEN)) {
			/* This Auth Request could not exist unless our PKEX
			 * Commit-Reveal Response reached the peer, even though
			 * the local TX status reported no ACK. Finish PKEX now
			 * instead of dropping the peer's bootstrapping key. */
			wpa_printf(MSG_DEBUG,
				"DPP: Finish PKEX despite no-ACK since Auth"
				" Request from peer implies it worked");
			peer_bi = wpas_dpp_pkex_finish(wpa_s, src, freq,
							freq_offset);
		}

		if (!peer_bi || peer_bi->type != DPP_BOOTSTRAP_PKEX) {
			wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_FAIL
				"No matching peer bootstrapping key found for PKEX - ignore message");
			wpas_dpp_end_pending_sess(wpa_s, src,
						  DPP_RESULT_PKEX_CODE_MISMATCH);
			return;
		}

		if (os_memcmp(peer_bi->pubkey_hash, own_bi->peer_pubkey_hash,
			      SHA256_MAC_LEN) != 0) {
			wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_FAIL
				"Mismatching peer PKEX bootstrapping key - ignore message");
			wpas_dpp_end_pending_sess(wpa_s, src,
						  DPP_RESULT_PKEX_CODE_MISMATCH);
			return;
		}
	}

	if (wpa_s->dpp_auth) {
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_FAIL
			"Already in DPP authentication exchange - ignore new one");
		wpas_dpp_end_pending_sess(wpa_s, src, DPP_RESULT_ABORTED);
		return;
	}

	wpa_s->dpp_pkex_wait_auth_req = false;
	wpa_s->dpp_gas_client = 0;
	wpa_s->dpp_gas_server = 0;
	wpa_s->dpp_auth_ok_on_ack = 0;
	wpa_s->dpp_auth = dpp_auth_req_rx(wpa_s->dpp, wpa_s,
					  wpa_s->dpp_allowed_roles,
					  wpa_s->dpp_qr_mutual,
					  peer_bi, own_bi, freq, freq_offset, hdr, buf, len);
	if (!wpa_s->dpp_auth) {
		wpa_printf(MSG_DEBUG, "DPP: No response generated");
		wpas_dpp_end_pending_sess(wpa_s, src,
					  DPP_RESULT_AUTH_INIT_FAILED);
		return;
	}
	wpas_dpp_set_testing_options(wpa_s, wpa_s->dpp_auth);
	if (dpp_set_configurator(wpa_s->dpp_auth,
				 wpa_s->dpp_configurator_params) < 0) {
		dpp_auth_deinit(wpa_s->dpp_auth);
		wpa_s->dpp_auth = NULL;
		wpas_dpp_end_pending_sess(wpa_s, src,
					  DPP_RESULT_AUTH_INIT_FAILED);
		return;
	}
	os_memcpy(wpa_s->dpp_auth->peer_mac_addr, src, ETH_ALEN);

	if (!dpp_session_adopt(wpa_s, &wpa_s->dpp_auth->sess,
			       &wpa_s->dpp_handover_sess, src) &&
	    !dpp_session_adopt(wpa_s, &wpa_s->dpp_auth->sess,
			       &wpa_s->dpp_chirp_sess, src))
		dpp_session_begin(wpa_s, &wpa_s->dpp_auth->sess,
				  dpp_bootstrap_session_method(own_bi),
				  wpa_s->dpp_auth->configurator ?
				  DPP_ROLE_CONFIGURATOR : DPP_ROLE_ENROLLEE);
	dpp_session_note_peer(&wpa_s->dpp_auth->sess, src);
	dpp_session_note_bootstrap_id_own(&wpa_s->dpp_auth->sess, own_bi->id);
	if (peer_bi)
		dpp_session_note_bootstrap_id_peer(&wpa_s->dpp_auth->sess,
						   peer_bi->id);
	dpp_session_progress(&wpa_s->dpp_auth->sess, DPP_STAGE_AUTH_REQ);

	if (wpa_s->dpp_listen_freq &&
	    wpa_s->dpp_listen_freq != wpa_s->dpp_auth->curr_freq) {
		wpa_printf(MSG_DEBUG,
			   "DPP: Stop listen on %u MHz to allow response on the request %u MHz",
			   wpa_s->dpp_listen_freq, wpa_s->dpp_auth->curr_freq);
		wpa_s->dpp_tx_auth_resp_on_roc_stop = true;
		eloop_register_timeout(0, 100000,
				       wpas_dpp_tx_auth_resp_roc_timeout,
				       wpa_s, NULL);
		wpas_dpp_listen_stop(wpa_s);
		return;
	}
	wpa_s->dpp_tx_auth_resp_on_roc_stop = false;
	wpa_s->dpp_tx_chan_change = false;

	MORSE_DPP_EVT_CALL(MORSE_DPP_EVT_AUTH_REQ_RX, auth_req_rx,
			   .peer_mac = src);
	wpas_dpp_tx_auth_resp(wpa_s);
}


void wpas_dpp_tx_wait_expire(struct wpa_supplicant *wpa_s)
{
	struct dpp_authentication *auth = wpa_s->dpp_auth;
	int freq;
	int freq_offset;

#ifdef CONFIG_DPP3
	if (wpa_s->dpp_pb_announcement && wpa_s->dpp_pb_discovery_done) {
		wpa_printf(MSG_DEBUG,
			   "DPP: Failed to send push button announcement");
		eloop_cancel_timeout(wpas_dpp_pb_next, wpa_s, NULL);
		if (eloop_register_timeout(0, 0, wpas_dpp_pb_next,
					   wpa_s, NULL) < 0)
			wpas_dpp_push_button_stop(wpa_s);
	}
#endif /* CONFIG_DPP3 */

	if (wpa_s->dpp_listen_on_tx_expire && auth && auth->neg_freq) {
		wpa_printf(MSG_DEBUG,
			   "DPP: Start listen on neg_freq %u.%03u MHz based on TX wait expiration on the previous channel",
			   auth->neg_freq, auth->neg_freq_offset);
		eloop_cancel_timeout(wpas_dpp_neg_freq_timeout, wpa_s, NULL);
		wpas_dpp_listen_start(wpa_s, auth->neg_freq, auth->neg_freq_offset);
		return;
	}

	if (!wpa_s->dpp_gas_server || !auth) {
		if (auth && auth->waiting_auth_resp &&
		    eloop_is_timeout_registered(wpas_dpp_drv_wait_timeout,
						wpa_s, NULL)) {
			eloop_cancel_timeout(wpas_dpp_drv_wait_timeout,
					     wpa_s, NULL);
			wpa_printf(MSG_DEBUG,
				   "DPP: Call wpas_dpp_auth_init_next() from %s",
				   __func__);
			wpas_dpp_auth_init_next(wpa_s);
		}
		return;
	}

	freq = auth->neg_freq > 0 ? auth->neg_freq : auth->curr_freq;
	freq_offset = auth->neg_freq > 0 ? auth->neg_freq_offset : auth->curr_freq_offset;
	if (wpa_s->dpp_listen_work ||
		  ((int) wpa_s->dpp_listen_freq == freq &&
		   (int) wpa_s->dpp_listen_freq_offset == freq_offset))
		return; /* listen state is already in progress */

	wpa_printf(MSG_DEBUG, "DPP: Start listen on %u.%03u MHz for GAS", freq, freq_offset);
	wpa_s->dpp_in_response_listen = 1;
	wpas_dpp_listen_start(wpa_s, freq, freq_offset);
}


static void wpas_dpp_start_gas_server(struct wpa_supplicant *wpa_s)
{
	struct dpp_authentication *auth = wpa_s->dpp_auth;

	wpa_printf(MSG_DEBUG,
		   "DPP: Starting GAS server (curr_freq=%d neg_freq=%d dpp_listen_freq=%d dpp_listen_work=%d)",
		   auth->curr_freq, auth->neg_freq, wpa_s->dpp_listen_freq,
		   !!wpa_s->dpp_listen_work);
	wpa_s->dpp_gas_server = 1;
}


static struct wpa_ssid * wpas_dpp_add_network(struct wpa_supplicant *wpa_s,
					      struct dpp_authentication *auth,
					      struct dpp_config_obj *conf)
{
	struct wpa_ssid *ssid;

#ifdef CONFIG_DPP2
	if (conf->akm == DPP_AKM_SAE) {
#ifdef CONFIG_SAE
		struct wpa_driver_capa capa;
		int res;

		res = wpa_drv_get_capa(wpa_s, &capa);
		if (res == 0 &&
		    !(capa.key_mgmt_iftype[WPA_IF_STATION] &
		      WPA_DRIVER_CAPA_KEY_MGMT_SAE) &&
		    !(wpa_s->drv_flags & WPA_DRIVER_FLAGS_SAE) &&
		    !(wpa_s->drv_flags2 & WPA_DRIVER_FLAGS2_SAE_OFFLOAD_STA)) {
			wpa_printf(MSG_INFO,
				   "DPP: SAE not supported by the driver");
			return NULL;
		}
#else /* CONFIG_SAE */
		wpa_printf(MSG_INFO, "DPP: SAE not supported in the build");
		return NULL;
#endif /* CONFIG_SAE */
	}
#endif /* CONFIG_DPP2 */

	ssid = wpa_config_add_network(wpa_s->conf);
	if (!ssid)
		return NULL;
	wpas_notify_network_added(wpa_s, ssid);
	wpa_config_set_network_defaults(ssid);
	if (wpa_s->drv_capa_known &&
	    (wpa_s->drv_enc & WPA_DRIVER_CAPA_ENC_GCMP)) {
		ssid->pairwise_cipher |= WPA_CIPHER_GCMP;
		ssid->group_cipher |= WPA_CIPHER_GCMP;
	}
	if (wpa_s->drv_capa_known &&
	    (wpa_s->drv_enc & WPA_DRIVER_CAPA_ENC_GCMP_256)) {
		ssid->pairwise_cipher |= WPA_CIPHER_GCMP_256;
		ssid->group_cipher |= WPA_CIPHER_GCMP_256;
	}
	if (wpa_s->drv_capa_known &&
	    (wpa_s->drv_enc & WPA_DRIVER_CAPA_ENC_CCMP_256)) {
		ssid->pairwise_cipher |= WPA_CIPHER_CCMP_256;
		ssid->group_cipher |= WPA_CIPHER_CCMP_256;
	}
	ssid->disabled = 1;

	ssid->ssid = os_malloc(conf->ssid_len);
	if (!ssid->ssid)
		goto fail;
	os_memcpy(ssid->ssid, conf->ssid, conf->ssid_len);
	ssid->ssid_len = conf->ssid_len;

#ifdef CONFIG_DPP3
	if (conf->akm == DPP_AKM_SAE && conf->password_id[0]) {
		size_t len = os_strlen(conf->password_id);

		ssid->sae_password_id = os_zalloc(len + 1);
		if (!ssid->sae_password_id)
			goto fail;
		os_memcpy(ssid->sae_password_id, conf->password_id, len);
	}
#endif /* CONFIG_DPP3 */

	if (conf->connector) {
		if (dpp_akm_dpp(conf->akm)) {
			ssid->key_mgmt = WPA_KEY_MGMT_DPP;
			ssid->ieee80211w = MGMT_FRAME_PROTECTION_REQUIRED;
		}
		ssid->dpp_connector = os_strdup(conf->connector);
		if (!ssid->dpp_connector)
			goto fail;

		ssid->dpp_connector_privacy =
			wpa_s->conf->dpp_connector_privacy_default;
	}

	if (conf->c_sign_key) {
		ssid->dpp_csign = os_malloc(wpabuf_len(conf->c_sign_key));
		if (!ssid->dpp_csign)
			goto fail;
		os_memcpy(ssid->dpp_csign, wpabuf_head(conf->c_sign_key),
			  wpabuf_len(conf->c_sign_key));
		ssid->dpp_csign_len = wpabuf_len(conf->c_sign_key);
	}

	if (conf->pp_key) {
		ssid->dpp_pp_key = os_malloc(wpabuf_len(conf->pp_key));
		if (!ssid->dpp_pp_key)
			goto fail;
		os_memcpy(ssid->dpp_pp_key, wpabuf_head(conf->pp_key),
			  wpabuf_len(conf->pp_key));
		ssid->dpp_pp_key_len = wpabuf_len(conf->pp_key);
	}

	if (auth->net_access_key) {
		ssid->dpp_netaccesskey =
			os_malloc(wpabuf_len(auth->net_access_key));
		if (!ssid->dpp_netaccesskey)
			goto fail;
		os_memcpy(ssid->dpp_netaccesskey,
			  wpabuf_head(auth->net_access_key),
			  wpabuf_len(auth->net_access_key));
		ssid->dpp_netaccesskey_len = wpabuf_len(auth->net_access_key);
		ssid->dpp_netaccesskey_expiry = auth->net_access_key_expiry;
	}

	if (!conf->connector || dpp_akm_psk(conf->akm) ||
	    dpp_akm_sae(conf->akm)) {
		if (!conf->connector || !dpp_akm_dpp(conf->akm))
			ssid->key_mgmt = 0;
		if (dpp_akm_psk(conf->akm))
			ssid->key_mgmt |= WPA_KEY_MGMT_PSK |
				WPA_KEY_MGMT_PSK_SHA256 | WPA_KEY_MGMT_FT_PSK;
		if (dpp_akm_sae(conf->akm))
			ssid->key_mgmt |= WPA_KEY_MGMT_SAE |
				WPA_KEY_MGMT_FT_SAE;
		if (dpp_akm_psk(conf->akm))
			ssid->ieee80211w = MGMT_FRAME_PROTECTION_OPTIONAL;
		else
			ssid->ieee80211w = MGMT_FRAME_PROTECTION_REQUIRED;
		if (conf->passphrase[0] && dpp_akm_psk(conf->akm)) {
			if (wpa_config_set_quoted(ssid, "psk",
						  conf->passphrase) < 0)
				goto fail;
			wpa_config_update_psk(ssid);
			ssid->export_keys = 1;
		} else if (conf->passphrase[0] && dpp_akm_sae(conf->akm)) {
			if (wpa_config_set_quoted(ssid, "sae_password",
						  conf->passphrase) < 0)
				goto fail;
			ssid->export_keys = 1;
		} else {
			ssid->psk_set = conf->psk_set;
			os_memcpy(ssid->psk, conf->psk, PMK_LEN);
		}
	}

#if defined(CONFIG_DPP2) && defined(IEEE8021X_EAPOL) && !defined(MM_IOT_DPP_DISABLE_DOT1X)
	if (conf->akm == DPP_AKM_DOT1X) {
		int i;
		char name[100], blobname[128];
		struct wpa_config_blob *blob;

		ssid->key_mgmt = WPA_KEY_MGMT_IEEE8021X |
			WPA_KEY_MGMT_IEEE8021X_SHA256 |
			WPA_KEY_MGMT_IEEE8021X_SHA384;
		ssid->ieee80211w = MGMT_FRAME_PROTECTION_OPTIONAL;

		if (conf->cacert) {
			/* caCert is DER-encoded X.509v3 certificate for the
			 * server certificate if that is different from the
			 * trust root included in certBag. */
			/* TODO: ssid->eap.cert.ca_cert */
		}

		if (conf->certs) {
			for (i = 0; ; i++) {
				os_snprintf(name, sizeof(name), "dpp-certs-%d",
					    i);
				if (!wpa_config_get_blob(wpa_s->conf, name))
					break;
			}

			blob = os_zalloc(sizeof(*blob));
			if (!blob)
				goto fail;
			blob->len = wpabuf_len(conf->certs);
			blob->name = os_strdup(name);
			blob->data = os_malloc(blob->len);
			if (!blob->name || !blob->data) {
				wpa_config_free_blob(blob);
				goto fail;
			}
			os_memcpy(blob->data, wpabuf_head(conf->certs),
				  blob->len);
			os_snprintf(blobname, sizeof(blobname), "blob://%s",
				    name);
			wpa_config_set_blob(wpa_s->conf, blob);
			wpa_printf(MSG_DEBUG, "DPP: Added certificate blob %s",
				   name);
			ssid->eap.cert.client_cert = os_strdup(blobname);
			if (!ssid->eap.cert.client_cert)
				goto fail;

			/* TODO: ssid->eap.identity from own certificate */
			if (wpa_config_set(ssid, "identity", "\"dpp-ent\"",
					   0) < 0)
				goto fail;
		}

		if (auth->priv_key) {
			for (i = 0; ; i++) {
				os_snprintf(name, sizeof(name), "dpp-key-%d",
					    i);
				if (!wpa_config_get_blob(wpa_s->conf, name))
					break;
			}

			blob = os_zalloc(sizeof(*blob));
			if (!blob)
				goto fail;
			blob->len = wpabuf_len(auth->priv_key);
			blob->name = os_strdup(name);
			blob->data = os_malloc(blob->len);
			if (!blob->name || !blob->data) {
				wpa_config_free_blob(blob);
				goto fail;
			}
			os_memcpy(blob->data, wpabuf_head(auth->priv_key),
				  blob->len);
			os_snprintf(blobname, sizeof(blobname), "blob://%s",
				    name);
			wpa_config_set_blob(wpa_s->conf, blob);
			wpa_printf(MSG_DEBUG, "DPP: Added private key blob %s",
				   name);
			ssid->eap.cert.private_key = os_strdup(blobname);
			if (!ssid->eap.cert.private_key)
				goto fail;
		}

		if (conf->server_name) {
			ssid->eap.cert.domain_suffix_match =
				os_strdup(conf->server_name);
			if (!ssid->eap.cert.domain_suffix_match)
				goto fail;
		}

		/* TODO: Use entCreds::eapMethods */
		if (wpa_config_set(ssid, "eap", "TLS", 0) < 0)
			goto fail;
	}
#endif /* CONFIG_DPP2 && IEEE8021X_EAPOL */

	os_memcpy(wpa_s->dpp_last_ssid, conf->ssid, conf->ssid_len);
	wpa_s->dpp_last_ssid_len = conf->ssid_len;

	return ssid;
fail:
	wpas_notify_network_removed(wpa_s, ssid);
	wpa_config_remove_network(wpa_s->conf, ssid->id);
	return NULL;
}


/*
 * Remove existing profiles with the same SSID so that the newly provisioned
 * credentials are used instead of stale ones. Profiles added for earlier
 * Config Objects of this same exchange are kept.
 */
static void wpas_dpp_remove_same_ssid(struct wpa_supplicant *wpa_s,
				      struct dpp_authentication *auth,
				      struct dpp_config_obj *conf)
{
	struct dpp_config_obj *prev;
	struct wpa_ssid *ssid, *next;

	for (prev = auth->conf_obj; prev < conf; prev++) {
		if (prev->ssid_len == conf->ssid_len &&
		    os_memcmp(prev->ssid, conf->ssid, conf->ssid_len) == 0)
			return;
	}

	for (ssid = wpa_s->conf->ssid; ssid; ssid = next) {
		next = ssid->next;
		if (ssid->ssid_len != conf->ssid_len ||
		    os_memcmp(ssid->ssid, conf->ssid, conf->ssid_len) != 0)
			continue;
		wpa_printf(MSG_DEBUG,
			   "DPP: Remove network profile %d with the same SSID",
			   ssid->id);
#ifdef CONFIG_DPP2
		if (ssid == wpa_s->dpp_reconfig_ssid) {
			wpa_s->dpp_reconfig_ssid = NULL;
			wpa_s->dpp_reconfig_ssid_id = -1;
		}
#endif /* CONFIG_DPP2 */
		wpa_supplicant_remove_network(wpa_s, ssid->id);
	}
}


static int wpas_dpp_process_config(struct wpa_supplicant *wpa_s,
				   struct dpp_authentication *auth,
				   struct dpp_config_obj *conf)
{
	struct wpa_ssid *ssid;

	if (wpa_s->conf->dpp_config_processing < 1)
		return 0;

	if (wpa_s->conf->dpp_config_processing == 2)
		wpas_dpp_remove_same_ssid(wpa_s, auth, conf);

	ssid = wpas_dpp_add_network(wpa_s, auth, conf);
	if (!ssid)
		return -1;

	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_NETWORK_ID "%d", ssid->id);
	if (wpa_s->conf->dpp_config_processing == 2)
		ssid->disabled = 0;

#ifndef CONFIG_NO_CONFIG_WRITE
	if (wpa_s->conf->update_config &&
	    wpa_config_write(wpa_s->confname, wpa_s->conf))
		wpa_printf(MSG_INFO, "DPP: Failed to update configuration");
#endif /* CONFIG_NO_CONFIG_WRITE */

	return 0;
}


static void wpas_dpp_post_process_config(struct wpa_supplicant *wpa_s,
					 struct dpp_authentication *auth)
{
#ifdef CONFIG_DPP2
	if (auth->reconfig && wpa_s->dpp_reconfig_ssid &&
	    wpa_config_get_network(wpa_s->conf, wpa_s->dpp_reconfig_ssid_id) ==
	    wpa_s->dpp_reconfig_ssid) {
		wpa_printf(MSG_DEBUG,
			   "DPP: Remove reconfigured network profile");
		wpas_notify_network_removed(wpa_s, wpa_s->dpp_reconfig_ssid);
		wpa_config_remove_network(wpa_s->conf,
					  wpa_s->dpp_reconfig_ssid_id);
		wpa_s->dpp_reconfig_ssid = NULL;
		wpa_s->dpp_reconfig_ssid_id = -1;
	}
#endif /* CONFIG_DPP2 */

	if (wpa_s->conf->dpp_config_processing < 2)
		return;

#ifdef CONFIG_DPP2
	if (auth->peer_version >= 2) {
		wpa_printf(MSG_DEBUG,
			   "DPP: Postpone connection attempt to wait for completion of DPP Configuration Result");
		auth->connect_on_tx_status = 1;
		return;
	}
#endif /* CONFIG_DPP2 */

	wpas_dpp_try_to_connect(wpa_s);
}


static int wpas_dpp_handle_config_obj(struct wpa_supplicant *wpa_s,
				      struct dpp_authentication *auth,
				      struct dpp_config_obj *conf)
{
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_CONF_RECEIVED);
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_CONFOBJ_AKM "%s",
		dpp_akm_str(conf->akm));
	if (conf->ssid_len)
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_CONFOBJ_SSID "%s",
			wpa_ssid_txt(conf->ssid, conf->ssid_len));
	if (conf->ssid_charset)
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_CONFOBJ_SSID_CHARSET "%d",
			conf->ssid_charset);
	if (conf->connector) {
		/* TODO: Save the Connector and consider using a command
		 * to fetch the value instead of sending an event with
		 * it. The Connector could end up being larger than what
		 * most clients are ready to receive as an event
		 * message. */
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_CONNECTOR "%s",
			conf->connector);
	}
	if (conf->passphrase[0]) {
		char hex[64 * 2 + 1];

		wpa_snprintf_hex(hex, sizeof(hex),
				 (const u8 *) conf->passphrase,
				 os_strlen(conf->passphrase));
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_CONFOBJ_PASS "%s",
			hex);
	} else if (conf->psk_set) {
		char hex[PMK_LEN * 2 + 1];

		wpa_snprintf_hex(hex, sizeof(hex), conf->psk, PMK_LEN);
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_CONFOBJ_PSK "%s",
			hex);
	}
#ifdef CONFIG_DPP3
	if (conf->password_id[0]) {
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_CONFOBJ_IDPASS "%s",
			conf->password_id);
	}
#endif /* CONFIG_DPP3 */
	if (conf->c_sign_key) {
		char *hex;
		size_t hexlen;

		hexlen = 2 * wpabuf_len(conf->c_sign_key) + 1;
		hex = os_malloc(hexlen);
		if (hex) {
			wpa_snprintf_hex(hex, hexlen,
					 wpabuf_head(conf->c_sign_key),
					 wpabuf_len(conf->c_sign_key));
			wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_C_SIGN_KEY "%s",
				hex);
			os_free(hex);
		}
	}
	if (conf->pp_key) {
		char *hex;
		size_t hexlen;

		hexlen = 2 * wpabuf_len(conf->pp_key) + 1;
		hex = os_malloc(hexlen);
		if (hex) {
			wpa_snprintf_hex(hex, hexlen,
					 wpabuf_head(conf->pp_key),
					 wpabuf_len(conf->pp_key));
			wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_PP_KEY "%s", hex);
			os_free(hex);
		}
	}
	if (auth->net_access_key) {
		char *hex;
		size_t hexlen;

		hexlen = 2 * wpabuf_len(auth->net_access_key) + 1;
		hex = os_malloc(hexlen);
		if (hex) {
			wpa_snprintf_hex(hex, hexlen,
					 wpabuf_head(auth->net_access_key),
					 wpabuf_len(auth->net_access_key));
			if (auth->net_access_key_expiry)
				wpa_msg(wpa_s, MSG_INFO,
					DPP_EVENT_NET_ACCESS_KEY "%s %lu", hex,
					(long unsigned)
					auth->net_access_key_expiry);
			else
				wpa_msg(wpa_s, MSG_INFO,
					DPP_EVENT_NET_ACCESS_KEY "%s", hex);
			os_free(hex);
		}
	}

#ifdef CONFIG_DPP2
	if (conf->certbag) {
		char *b64;

		b64 = base64_encode_no_lf(wpabuf_head(conf->certbag),
					  wpabuf_len(conf->certbag), NULL);
		if (b64)
			wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_CERTBAG "%s", b64);
		os_free(b64);
	}

	if (conf->cacert) {
		char *b64;

		b64 = base64_encode_no_lf(wpabuf_head(conf->cacert),
					  wpabuf_len(conf->cacert), NULL);
		if (b64)
			wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_CACERT "%s", b64);
		os_free(b64);
	}

	if (conf->server_name)
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_SERVER_NAME "%s",
			conf->server_name);
#endif /* CONFIG_DPP2 */

	/* Only DPP Configuration Result frame to go. */
	dpp_session_progress(&auth->sess, DPP_STAGE_CONF_DONE);

	MORSE_DPP_EVT_CALL(MORSE_DPP_EVT_CONF_RECEIVED, conf_received,
			   .conf_obj = conf);

	return wpas_dpp_process_config(wpa_s, auth, conf);
}


static int wpas_dpp_handle_key_pkg(struct wpa_supplicant *wpa_s,
				   struct dpp_asymmetric_key *key)
{
#ifdef CONFIG_DPP2
	int res;

	if (!key)
		return 0;

	wpa_printf(MSG_DEBUG, "DPP: Received Configurator backup");
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_CONF_RECEIVED);
	wpa_s->dpp_conf_backup_received = true;

	while (key) {
		res = dpp_configurator_from_backup(wpa_s->dpp, key);
		if (res < 0)
			return -1;
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_CONFIGURATOR_ID "%d",
			res);
		key = key->next;
	}
#endif /* CONFIG_DPP2 */

	return 0;
}


#ifdef CONFIG_DPP2
static void wpas_dpp_build_csr(void *eloop_ctx, void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;
	struct dpp_authentication *auth = wpa_s->dpp_auth;

	if (!auth || !auth->csrattrs)
		return;

	wpa_printf(MSG_DEBUG, "DPP: Build CSR");
	wpabuf_free(auth->csr);
	/* TODO: Additional information needed for CSR based on csrAttrs */
	auth->csr = dpp_build_csr(auth, wpa_s->conf->dpp_name ?
				  wpa_s->conf->dpp_name : "Test");
	if (!auth->csr) {
		dpp_session_end(wpa_s, &auth->sess,
				DPP_RESULT_FRAME_BUILD_FAILED);
		dpp_auth_deinit(wpa_s->dpp_auth);
		wpa_s->dpp_auth = NULL;
		return;
	}

	wpas_dpp_start_gas_client(wpa_s);
}
#endif /* CONFIG_DPP2 */


#ifdef CONFIG_DPP3
static void wpas_dpp_build_new_key(void *eloop_ctx, void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;
	struct dpp_authentication *auth = wpa_s->dpp_auth;

	if (!auth || !auth->waiting_new_key)
		return;

	wpa_printf(MSG_DEBUG, "DPP: Build config request with a new key");
	wpas_dpp_start_gas_client(wpa_s);
}
#endif /* CONFIG_DPP3 */


static void wpas_dpp_gas_resp_cb(void *ctx, const u8 *addr, u8 dialog_token,
				 enum gas_query_result result,
				 const struct wpabuf *adv_proto,
				 const struct wpabuf *resp, u16 status_code)
{
	struct wpa_supplicant *wpa_s = ctx;
	const u8 *pos;
	struct dpp_authentication *auth = wpa_s->dpp_auth;
	int res;
	enum dpp_status_error status = DPP_STATUS_CONFIG_REJECTED;
	unsigned int i;

	eloop_cancel_timeout(wpas_dpp_gas_client_timeout, wpa_s, NULL);
	wpa_s->dpp_gas_dialog_token = -1;

	if (!auth || (!auth->auth_success && !auth->reconfig_success) ||
	    !ether_addr_equal(addr, auth->peer_mac_addr)) {
		wpa_printf(MSG_INFO, "DPP: No matching exchange in progress");
		return;
	}
	if (result != GAS_QUERY_SUCCESS ||
	    !resp || status_code != WLAN_STATUS_SUCCESS) {
		wpa_printf(MSG_INFO, "DPP: GAS query did not succeed (try: %d)",
			auth->conf_req_tries);

		if (result == GAS_QUERY_DELETED_AT_DEINIT ||
		    result == GAS_QUERY_STOPPED) {
			wpa_printf(MSG_DEBUG,
				   "DPP: GAS query stopped/deinit, not restarting GAS client");
			goto fail;
		}

		if (auth->conf_req_tries >= 5)
			goto fail;

		auth->conf_req_tries++;
		wpas_dpp_start_gas_client(wpa_s);
		wpa_printf(MSG_INFO, "DPP: Restarting GAS client to resend GAS request");
		return;
	}

	wpa_hexdump_buf(MSG_DEBUG, "DPP: Configuration Response adv_proto",
			adv_proto);
	wpa_hexdump_buf(MSG_DEBUG, "DPP: Configuration Response (GAS response)",
			resp);

	if (wpabuf_len(adv_proto) != 10 ||
	    !(pos = wpabuf_head(adv_proto)) ||
	    pos[0] != WLAN_EID_ADV_PROTO ||
	    pos[1] != 8 ||
	    pos[3] != WLAN_EID_VENDOR_SPECIFIC ||
	    pos[4] != 5 ||
	    WPA_GET_BE24(&pos[5]) != OUI_WFA ||
	    pos[8] != 0x1a ||
	    pos[9] != 1) {
		wpa_printf(MSG_DEBUG,
			   "DPP: Not a DPP Advertisement Protocol ID");
		goto fail;
	}

	res = dpp_conf_resp_rx(auth, resp);
#ifdef CONFIG_DPP2
	if (res == -2) {
		wpa_printf(MSG_DEBUG, "DPP: CSR needed");
		eloop_register_timeout(0, 0, wpas_dpp_build_csr, wpa_s, NULL);
		return;
	}
#endif /* CONFIG_DPP2 */
#ifdef CONFIG_DPP3
	if (res == -3) {
		wpa_printf(MSG_DEBUG, "DPP: New protocol key needed");
		eloop_register_timeout(0, 0, wpas_dpp_build_new_key, wpa_s,
				       NULL);
		return;
	}
#endif /* CONFIG_DPP3 */
	if (res < 0) {
		wpa_printf(MSG_DEBUG, "DPP: Configuration attempt failed");
		goto fail;
	}

	wpa_s->dpp_conf_backup_received = false;
	for (i = 0; i < auth->num_conf_obj; i++) {
		res = wpas_dpp_handle_config_obj(wpa_s, auth,
						 &auth->conf_obj[i]);
		if (res < 0)
			goto fail;
	}
	if (auth->num_conf_obj)
		wpas_dpp_post_process_config(wpa_s, auth);
	if (wpas_dpp_handle_key_pkg(wpa_s, auth->conf_key_pkg) < 0)
		goto fail;

	status = DPP_STATUS_OK;
#ifdef CONFIG_TESTING_OPTIONS
	if (dpp_test == DPP_TEST_REJECT_CONFIG) {
		wpa_printf(MSG_INFO, "DPP: TESTING - Reject Config Object");
		status = DPP_STATUS_CONFIG_REJECTED;
	}
#endif /* CONFIG_TESTING_OPTIONS */
fail:
	if (status != DPP_STATUS_OK) {
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_CONF_FAILED);
		MORSE_DPP_EVT_CALL(MORSE_DPP_EVT_CONF_FAILED, conf_failed,
				   .reason = MORSE_DPP_CONF_FAILURE_RESPONSE_ERROR);
		dpp_session_end(wpa_s, &auth->sess,
				DPP_RESULT_CONF_STATUS_ERROR);
	}
#ifdef CONFIG_DPP2
	if (auth->peer_version >= 2 &&
	    auth->conf_resp_status == DPP_STATUS_OK) {
		struct wpabuf *msg;

		wpa_printf(MSG_DEBUG, "DPP: Send DPP Configuration Result");
		msg = dpp_build_conf_result(auth, status);
		if (!msg) {
			dpp_session_end(wpa_s, &auth->sess,
					DPP_RESULT_CONF_SEND_FAILED);
			goto fail2;
		}

		wpa_msg(wpa_s, MSG_INFO,
			DPP_EVENT_TX "dst=" MACSTR
			" freq=%u freq_offset=%u chan=%d type=%d type_str=%s",
			MAC2STR(addr), auth->curr_freq, auth->curr_freq_offset,
			ieee80211_freq_to_display_chan(auth->curr_freq, auth->curr_freq_offset,
						       wpa_s->conf->country),
			DPP_PA_CONFIGURATION_RESULT,
			dpp_pa_frame_type_txt(DPP_PA_CONFIGURATION_RESULT));
		offchannel_send_action(wpa_s, auth->curr_freq, auth->curr_freq_offset,
				       addr, wpa_s->own_addr, broadcast,
				       wpabuf_head(msg),
				       wpabuf_len(msg),
				       500, wpas_dpp_tx_status, 0);
		wpabuf_free(msg);
		auth->conf_result_pending_tx = 1;

		/* This exchange will be terminated in the TX status handler */
		if (wpa_s->conf->dpp_config_processing < 2 ||
		    wpa_s->dpp_conf_backup_received)
			auth->remove_on_tx_status = 1;
		return;
	}
fail2:
#endif /* CONFIG_DPP2 */
	/* No Configuration Result frame is sent, so the exchange ends here. */
	dpp_session_end(wpa_s, &auth->sess, DPP_RESULT_SUCCESS);
	dpp_auth_deinit(wpa_s->dpp_auth);
	wpa_s->dpp_auth = NULL;
}


static void wpas_dpp_gas_client_timeout(void *eloop_ctx, void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;
	struct dpp_authentication *auth = wpa_s->dpp_auth;

	if (!wpa_s->dpp_gas_client || !auth ||
	    (!auth->auth_success && !auth->reconfig_success))
		return;

	wpa_printf(MSG_DEBUG, "DPP: Timeout while waiting for Config Response");
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_CONF_FAILED);
	MORSE_DPP_EVT_CALL(MORSE_DPP_EVT_CONF_FAILED, conf_failed,
			   .reason = MORSE_DPP_CONF_FAILURE_TIMEOUT);
	dpp_session_end(wpa_s, &auth->sess, DPP_RESULT_CONF_TIMEOUT);
	dpp_auth_deinit(wpa_s->dpp_auth);
	wpa_s->dpp_auth = NULL;
}


static void wpas_dpp_start_gas_client(struct wpa_supplicant *wpa_s)
{
	struct dpp_authentication *auth = wpa_s->dpp_auth;
	struct wpabuf *buf;
	int res;
	int *supp_op_classes;

	wpa_s->dpp_gas_client = 1;
	offchannel_send_action_done(wpa_s);
	wpas_dpp_listen_stop(wpa_s);

#ifdef CONFIG_NO_RRM
	supp_op_classes = NULL;
#else /* CONFIG_NO_RRM */
	supp_op_classes = wpas_supp_op_classes(wpa_s);
#endif /* CONFIG_NO_RRM */
	buf = dpp_build_conf_req_helper(auth, wpa_s->conf->dpp_name,
					wpa_s->dpp_netrole,
					wpa_s->conf->dpp_mud_url,
					supp_op_classes,
					wpa_s->conf->dpp_extra_conf_req_name,
					wpa_s->conf->dpp_extra_conf_req_value);
	os_free(supp_op_classes);
	if (!buf) {
		wpa_printf(MSG_INFO,
			   "DPP: No configuration request data available");
		return;
	}

	wpa_printf(MSG_DEBUG, "DPP: GAS request to " MACSTR " (freq %u MHz)",
		   MAC2STR(auth->peer_mac_addr), auth->curr_freq);

	/* Use a 120 second timeout since the gas_query_req() operation could
	 * remain waiting indefinitely for the response if the Configurator
	 * keeps sending out comeback responses with additional delay. The
	 * DPP technical specification expects the Enrollee to continue sending
	 * out new Config Requests for 60 seconds, so this gives an extra 60
	 * second time after the last expected new Config Request for the
	 * Configurator to determine what kind of configuration to provide. */
	if (!eloop_is_timeout_registered(wpas_dpp_gas_client_timeout, wpa_s, NULL)) {
		eloop_register_timeout(120, 0, wpas_dpp_gas_client_timeout,
				       wpa_s, NULL);
	}

	res = gas_query_req(wpa_s->gas, auth->peer_mac_addr, auth->curr_freq,
			    auth->curr_freq_offset, 1, 1, buf, wpas_dpp_gas_resp_cb, wpa_s);
	if (res < 0) {
		wpa_msg(wpa_s, MSG_DEBUG, "GAS: Failed to send Query Request");
		wpabuf_free(buf);
	} else {
		wpa_printf(MSG_DEBUG,
			   "DPP: GAS query started with dialog token %u", res);
		wpa_s->dpp_gas_dialog_token = res;
		dpp_session_progress(&auth->sess, DPP_STAGE_CONF_REQ);
		MORSE_DPP_EVT_CALL_NOARGS(MORSE_DPP_EVT_CONF_REQ_TX);
	}
}


static void wpas_dpp_auth_success(struct wpa_supplicant *wpa_s, int initiator)
{
	wpa_printf(MSG_DEBUG, "DPP: Authentication succeeded");
	dpp_notify_auth_success(wpa_s->dpp_auth, initiator);
	MORSE_DPP_EVT_CALL(MORSE_DPP_EVT_AUTH_SUCCESS, auth_success,
			   .initiator = initiator);
#ifdef CONFIG_TESTING_OPTIONS
	if (dpp_test == DPP_TEST_STOP_AT_AUTH_CONF) {
		wpa_printf(MSG_INFO,
			   "DPP: TESTING - stop at Authentication Confirm");
		if (wpa_s->dpp_auth->configurator) {
			/* Prevent GAS response */
			wpa_s->dpp_auth->auth_success = 0;
		}
		return;
	}
#endif /* CONFIG_TESTING_OPTIONS */

	if (wpa_s->dpp_auth->configurator) {
		wpas_dpp_start_gas_server(wpa_s);
	} else {
		wpa_s->dpp_auth->conf_req_tries = 1;
		wpas_dpp_start_gas_client(wpa_s);
	}
}


static void wpas_dpp_rx_auth_resp(struct wpa_supplicant *wpa_s, const u8 *src,
				  const u8 *hdr, const u8 *buf, size_t len,
				  unsigned int freq, unsigned int freq_offset)
{
	struct dpp_authentication *auth = wpa_s->dpp_auth;
	struct wpabuf *msg;

	wpa_printf(MSG_DEBUG, "DPP: Authentication Response from " MACSTR
		   " (freq %u MHz)", MAC2STR(src), freq);

	if (!auth) {
		wpa_printf(MSG_INFO,
			   "DPP: No DPP Authentication in progress - drop");
		return;
	}

	if (!is_zero_ether_addr(auth->peer_mac_addr) &&
	    !ether_addr_equal(src, auth->peer_mac_addr)) {
		wpa_printf(MSG_INFO, "DPP: MAC address mismatch (expected "
			   MACSTR ") - drop", MAC2STR(auth->peer_mac_addr));
		return;
	}

	eloop_cancel_timeout(wpas_dpp_reply_wait_timeout, wpa_s, NULL);

	if (auth->curr_freq != freq && auth->neg_freq == freq &&
		auth->neg_freq_offset == freq_offset) {
		wpa_printf(MSG_DEBUG,
			   "DPP: Responder accepted request for different negotiation channel");
		auth->curr_freq = freq;
		auth->curr_freq_offset = freq_offset;
	}

	eloop_cancel_timeout(wpas_dpp_init_timeout, wpa_s, NULL);
	msg = dpp_auth_resp_rx(auth, hdr, buf, len);
	if (!msg) {
		if (auth->auth_resp_status == DPP_STATUS_RESPONSE_PENDING) {
			wpa_printf(MSG_DEBUG,
				   "DPP: Start wait for full response");
			offchannel_send_action_done(wpa_s);
			wpas_dpp_listen_start(wpa_s, auth->curr_freq, auth->curr_freq_offset);
			return;
		}
		wpa_printf(MSG_INFO, "DPP: No confirm generated");
		return;
	}
	os_memcpy(auth->peer_mac_addr, src, ETH_ALEN);

	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_TX "dst=" MACSTR
		" freq=%u freq_offset=%u chan=%d type=%d type_str=%s",
		MAC2STR(src), auth->curr_freq, auth->curr_freq_offset,
		ieee80211_freq_to_display_chan(auth->curr_freq, auth->curr_freq_offset,
					       wpa_s->conf->country),
		DPP_PA_AUTHENTICATION_CONF,
		dpp_pa_frame_type_txt(DPP_PA_AUTHENTICATION_CONF));
	offchannel_send_action(wpa_s, auth->curr_freq, auth->curr_freq_offset,
			       src, wpa_s->own_addr, broadcast,
			       wpabuf_head(msg), wpabuf_len(msg),
			       500, wpas_dpp_tx_status, 0);
	wpabuf_free(msg);
	wpa_s->dpp_auth_ok_on_ack = 1;
}


static void wpas_dpp_rx_auth_conf(struct wpa_supplicant *wpa_s, const u8 *src,
				  const u8 *hdr, const u8 *buf, size_t len)
{
	struct dpp_authentication *auth = wpa_s->dpp_auth;
	bool was_awaiting_auth_conf;

	wpa_printf(MSG_DEBUG, "DPP: Authentication Confirmation from " MACSTR,
		   MAC2STR(src));

	if (!auth) {
		wpa_printf(MSG_INFO,
			   "DPP: No DPP Authentication in progress - drop");
		return;
	}

	if (!ether_addr_equal(src, auth->peer_mac_addr)) {
		wpa_printf(MSG_INFO, "DPP: MAC address mismatch (expected "
			   MACSTR ") - drop", MAC2STR(auth->peer_mac_addr));
		return;
	}

	/* only ever set on the plain-auth responder path */
	was_awaiting_auth_conf = auth->waiting_auth_conf;
	eloop_cancel_timeout(wpas_dpp_auth_conf_wait_timeout, wpa_s, NULL);

	if (dpp_auth_conf_rx(auth, hdr, buf, len) < 0) {
		wpa_printf(MSG_INFO, "DPP: Authentication failed");
		if (was_awaiting_auth_conf) {
			offchannel_send_action_done(wpa_s);
			dpp_session_end(wpa_s, &auth->sess,
					DPP_RESULT_AUTH_DECRYPT_FAILED);
			dpp_auth_deinit(auth);
			wpa_s->dpp_auth = NULL;
		}
		return;
	}

	wpas_dpp_auth_success(wpa_s, 0);
}


#ifdef CONFIG_DPP2

static void wpas_dpp_config_result_wait_timeout(void *eloop_ctx,
						void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;
	struct dpp_authentication *auth = wpa_s->dpp_auth;

	if (!auth || !auth->waiting_conf_result)
		return;

	wpa_printf(MSG_DEBUG,
		   "DPP: Timeout while waiting for Configuration Result");
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_CONF_FAILED);
	MORSE_DPP_EVT_CALL(MORSE_DPP_EVT_CONF_FAILED, conf_failed,
			   .reason = MORSE_DPP_CONF_FAILURE_RESULT_TIMEOUT);
	dpp_session_end(wpa_s, &auth->sess, DPP_RESULT_CONF_RESULT_TIMEOUT);
	dpp_auth_deinit(auth);
	wpa_s->dpp_auth = NULL;
}


static void wpas_dpp_conn_status_result_wait_timeout(void *eloop_ctx,
						     void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;
	struct dpp_authentication *auth = wpa_s->dpp_auth;

	if (!auth || !auth->waiting_conn_status_result)
		return;

	wpa_printf(MSG_DEBUG,
		   "DPP: Timeout while waiting for Connection Status Result");
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_CONN_STATUS_RESULT "timeout");
	dpp_session_end(wpa_s, &auth->sess, DPP_RESULT_NET_INTRO_FAILED);
	wpas_dpp_listen_stop(wpa_s);
	dpp_auth_deinit(auth);
	wpa_s->dpp_auth = NULL;
}


#ifdef CONFIG_DPP3

static bool wpas_dpp_pb_active(struct wpa_supplicant *wpa_s)
{
	return (wpa_s->dpp_pb_time.sec || wpa_s->dpp_pb_time.usec) &&
		wpa_s->dpp_pb_configurator;
}


/* Get current PB session log (only one PB at a time).
 */
static struct dpp_session *
wpas_dpp_pb_sess(struct wpa_supplicant *wpa_s)
{
	if (wpa_s->dpp_auth && wpa_s->dpp_auth->sess.active &&
	    wpa_s->dpp_auth->sess.method == DPP_METHOD_PUSH_BUTTON)
		return &wpa_s->dpp_auth->sess;
	if (wpa_s->dpp_pkex && wpa_s->dpp_pkex->sess.active &&
	    wpa_s->dpp_pkex->sess.method == DPP_METHOD_PUSH_BUTTON)
		return &wpa_s->dpp_pkex->sess;
	if (wpa_s->dpp_handover_sess.active &&
	    wpa_s->dpp_handover_sess.method == DPP_METHOD_PUSH_BUTTON)
		return &wpa_s->dpp_handover_sess;
	if (wpa_s->dpp_pb_sess.active)
		return &wpa_s->dpp_pb_sess;
	return NULL;
}


static void wpas_dpp_remove_pb_hash(struct wpa_supplicant *wpa_s)
{
	int i;

	if (!wpa_s->dpp_pb_bi)
		return;
	for (i = 0; i < DPP_PB_INFO_COUNT; i++) {
		struct dpp_pb_info *info = &wpa_s->dpp_pb[i];

		if (info->rx_time.sec == 0 && info->rx_time.usec == 0)
			continue;
		if (os_memcmp(info->hash, wpa_s->dpp_pb_resp_hash,
			      SHA256_MAC_LEN) == 0) {
			/* Allow a new push button session to be established
			 * immediately without the successfully completed
			 * session triggering session overlap. */
			info->rx_time.sec = 0;
			info->rx_time.usec = 0;
			wpa_printf(MSG_DEBUG,
				   "DPP: Removed PB hash from session overlap detection due to successfully completed provisioning");
		}
	}
}

#endif /* CONFIG_DPP3 */


static void wpas_dpp_rx_conf_result(struct wpa_supplicant *wpa_s, const u8 *src,
				    const u8 *hdr, const u8 *buf, size_t len)
{
	struct dpp_authentication *auth = wpa_s->dpp_auth;
	enum dpp_status_error status;

	wpa_printf(MSG_DEBUG, "DPP: Configuration Result from " MACSTR,
		   MAC2STR(src));

	if (!auth || !auth->waiting_conf_result) {
		if (auth &&
		    ether_addr_equal(src, auth->peer_mac_addr) &&
		    gas_server_response_sent(wpa_s->gas_server,
					     auth->gas_server_ctx)) {
			/* This could happen if the TX status event gets delayed
			 * long enough for the Enrollee to have time to send
			 * the next frame before the TX status gets processed
			 * locally. */
			wpa_printf(MSG_INFO,
				   "DPP: GAS response was sent but TX status not yet received - assume it was ACKed since the Enrollee sent the next frame in the sequence");
			auth->waiting_conf_result = 1;
		} else {
			wpa_printf(MSG_INFO,
				   "DPP: No DPP Configuration waiting for result - drop");
			return;
		}
	}

	if (!ether_addr_equal(src, auth->peer_mac_addr)) {
		wpa_printf(MSG_INFO, "DPP: MAC address mismatch (expected "
			   MACSTR ") - drop", MAC2STR(auth->peer_mac_addr));
		return;
	}

	status = dpp_conf_result_rx(auth, hdr, buf, len);

	if (status == DPP_STATUS_OK && auth->send_conn_status) {
		int freq;
		int freq_offset;

		wpa_msg(wpa_s, MSG_INFO,
			DPP_EVENT_CONF_SENT "wait_conn_status=1 conf_status=%d",
			auth->conf_resp_status);
		wpa_printf(MSG_DEBUG, "DPP: Wait for Connection Status Result");
		eloop_cancel_timeout(wpas_dpp_config_result_wait_timeout,
				     wpa_s, NULL);
		auth->waiting_conn_status_result = 1;
		eloop_cancel_timeout(wpas_dpp_conn_status_result_wait_timeout,
				     wpa_s, NULL);
		eloop_register_timeout(16, 0,
				       wpas_dpp_conn_status_result_wait_timeout,
				       wpa_s, NULL);
		offchannel_send_action_done(wpa_s);
		freq = auth->neg_freq ? auth->neg_freq : auth->curr_freq;
		freq_offset = auth->neg_freq ? auth->neg_freq_offset : auth->curr_freq_offset;
		if (!wpa_s->dpp_in_response_listen ||
		    (int) wpa_s->dpp_listen_freq != freq)
			wpas_dpp_listen_start(wpa_s, freq, freq_offset);
		return;
	}
	offchannel_send_action_done(wpa_s);
	wpas_dpp_listen_stop(wpa_s);
	if (status == DPP_STATUS_OK) {
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_CONF_SENT "conf_status=%d",
			auth->conf_resp_status);
		dpp_session_end(wpa_s, &auth->sess, DPP_RESULT_SUCCESS);
	} else {
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_CONF_FAILED);
		dpp_session_end(wpa_s, &auth->sess, DPP_RESULT_CONF_REJECTED);
	}
	dpp_auth_deinit(auth);
	wpa_s->dpp_auth = NULL;
	eloop_cancel_timeout(wpas_dpp_config_result_wait_timeout, wpa_s, NULL);
#ifdef CONFIG_DPP3
	if (wpas_dpp_pb_active(wpa_s)) {
		if (status == DPP_STATUS_OK)
			wpas_dpp_remove_pb_hash(wpa_s);
		wpas_dpp_push_button_stop(wpa_s);
	}
#endif /* CONFIG_DPP3 */
}


static void wpas_dpp_rx_conn_status_result(struct wpa_supplicant *wpa_s,
					   const u8 *src, const u8 *hdr,
					   const u8 *buf, size_t len)
{
	struct dpp_authentication *auth = wpa_s->dpp_auth;
	enum dpp_status_error status;
	u8 ssid[SSID_MAX_LEN];
	size_t ssid_len = 0;
	char *channel_list = NULL;

	wpa_printf(MSG_DEBUG, "DPP: Connection Status Result");

	if (!auth || !auth->waiting_conn_status_result) {
		wpa_printf(MSG_INFO,
			   "DPP: No DPP Configuration waiting for connection status result - drop");
		return;
	}

	status = dpp_conn_status_result_rx(auth, hdr, buf, len,
					   ssid, &ssid_len, &channel_list);
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_CONN_STATUS_RESULT
		"result=%d ssid=%s channel_list=%s",
		status, wpa_ssid_txt(ssid, ssid_len),
		channel_list ? channel_list : "N/A");
	os_free(channel_list);
	offchannel_send_action_done(wpa_s);
	wpas_dpp_listen_stop(wpa_s);
	if (status == DPP_STATUS_OK)
		dpp_session_end(wpa_s, &auth->sess, DPP_RESULT_SUCCESS);
	else
		dpp_session_end(wpa_s, &auth->sess,
				DPP_RESULT_COULD_NOT_CONNECT);
	dpp_auth_deinit(auth);
	wpa_s->dpp_auth = NULL;
	eloop_cancel_timeout(wpas_dpp_conn_status_result_wait_timeout,
			     wpa_s, NULL);
}


static int wpas_dpp_process_conf_obj(void *ctx,
				     struct dpp_authentication *auth)
{
	struct wpa_supplicant *wpa_s = ctx;
	unsigned int i;
	int res = -1;

	for (i = 0; i < auth->num_conf_obj; i++) {
		res = wpas_dpp_handle_config_obj(wpa_s, auth,
						 &auth->conf_obj[i]);
		if (res)
			break;
	}
	if (!res) {
		wpas_dpp_post_process_config(wpa_s, auth);
		/* Over TCP there is no transmit status for the Configuration
		 * Result frame, so this is the last point at which the
		 * outcome can be reported. */
		dpp_session_end(wpa_s, &auth->sess, DPP_RESULT_SUCCESS);
	}

	return res;
}


static bool wpas_dpp_tcp_msg_sent(void *ctx, struct dpp_authentication *auth)
{
	struct wpa_supplicant *wpa_s = ctx;

	wpa_printf(MSG_DEBUG, "DPP: TCP message sent callback");

	if (auth->conf_result_pending_tx) {
		auth->conf_result_pending_tx = 0;
		MORSE_DPP_EVT_CALL_NOARGS(MORSE_DPP_EVT_CONF_RESULT_TX);
	}

	if (auth->connect_on_tx_status) {
		auth->connect_on_tx_status = 0;
		wpa_printf(MSG_DEBUG,
			   "DPP: Try to connect after completed configuration result");
		wpas_dpp_try_to_connect(wpa_s);
		if (auth->conn_status_requested) {
			wpa_printf(MSG_DEBUG,
				   "DPP: Start 15 second timeout for reporting connection status result");
			eloop_cancel_timeout(
				wpas_dpp_conn_status_result_timeout,
				wpa_s, NULL);
			eloop_register_timeout(
				15, 0, wpas_dpp_conn_status_result_timeout,
				wpa_s, NULL);
			return true;
		}
	}

	return false;
}


static void wpas_dpp_remove_bi(void *ctx, struct dpp_bootstrap_info *bi)
{
	struct wpa_supplicant *wpa_s = ctx;

	if (bi == wpa_s->dpp_chirp_bi)
		wpas_dpp_chirp_stop(wpa_s);
}


static void
wpas_dpp_rx_presence_announcement(struct wpa_supplicant *wpa_s, const u8 *src,
				  const u8 *hdr, const u8 *buf, size_t len,
				  unsigned int freq, unsigned int freq_offset)
{
	const u8 *r_bootstrap;
	u16 r_bootstrap_len;
	struct dpp_bootstrap_info *peer_bi;
	struct dpp_authentication *auth;
	unsigned int wait_time, max_wait_time;

	if (!wpa_s->dpp)
		return;

	if (wpa_s->dpp_auth) {
		wpa_printf(MSG_INFO,
			   "DPP: Ignore Presence Announcement during ongoing Authentication");
		return;
	}

	wpa_printf(MSG_DEBUG, "DPP: Presence Announcement from " MACSTR,
		   MAC2STR(src));

	r_bootstrap = dpp_get_attr(buf, len, DPP_ATTR_R_BOOTSTRAP_KEY_HASH,
				   &r_bootstrap_len);
	if (!r_bootstrap || r_bootstrap_len != SHA256_MAC_LEN) {
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_FAIL
			"Missing or invalid required Responder Bootstrapping Key Hash attribute");
		return;
	}
	wpa_hexdump(MSG_MSGDUMP, "DPP: Responder Bootstrapping Key Hash",
		    r_bootstrap, r_bootstrap_len);
	peer_bi = dpp_bootstrap_find_chirp(wpa_s->dpp, r_bootstrap);
	dpp_notify_chirp_received(wpa_s, peer_bi ? (int) peer_bi->id : -1, src,
				  freq, r_bootstrap);
	if (!peer_bi) {
		wpa_printf(MSG_INFO,
			   "DPP: No matching bootstrapping information found");
		return;
	}

	wpa_printf(MSG_DEBUG, "DPP: Start Authentication exchange with " MACSTR
		   " based on the received Presence Announcement",
		   MAC2STR(src));
	auth = dpp_auth_init(wpa_s->dpp, wpa_s, peer_bi, NULL,
			     DPP_CAPAB_CONFIGURATOR, freq, NULL, 0);
	if (!auth)
		return;
	wpas_dpp_set_testing_options(wpa_s, auth);
	if (dpp_set_configurator(auth, wpa_s->dpp_configurator_params) < 0) {
		dpp_auth_deinit(auth);
		return;
	}

	auth->neg_freq = freq;

	/* The source address of the Presence Announcement frame overrides any
	 * MAC address information from the bootstrapping information. */
	os_memcpy(auth->peer_mac_addr, src, ETH_ALEN);

	dpp_session_begin(wpa_s, &auth->sess, DPP_METHOD_CHIRP,
			  DPP_ROLE_CONFIGURATOR);
	dpp_session_note_peer(&auth->sess, src);
	dpp_session_note_bootstrap_id_peer(&auth->sess, peer_bi->id);

	wait_time = wpa_s->max_remain_on_chan;
	max_wait_time = wpa_s->dpp_resp_wait_time ?
		wpa_s->dpp_resp_wait_time : 2000;
	if (wait_time > max_wait_time)
		wait_time = max_wait_time;
	wpas_dpp_stop_listen_for_tx(wpa_s, freq, freq_offset, wait_time);

	wpa_s->dpp_auth = auth;
	if (wpas_dpp_auth_init_next(wpa_s) < 0) {
		dpp_session_end(wpa_s, &auth->sess,
				DPP_RESULT_AUTH_INIT_FAILED);
		dpp_auth_deinit(wpa_s->dpp_auth);
		wpa_s->dpp_auth = NULL;
	}
}


static void wpas_dpp_reconfig_reply_wait_timeout(void *eloop_ctx,
						 void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;
	struct dpp_authentication *auth = wpa_s->dpp_auth;

	if (!auth)
		return;

	wpa_printf(MSG_DEBUG, "DPP: Reconfig Reply wait timeout");
	offchannel_send_action_done(wpa_s);
	wpas_dpp_listen_stop(wpa_s);
	dpp_session_end(wpa_s, &auth->sess, DPP_RESULT_AUTH_NO_RESPONSE);
	dpp_auth_deinit(auth);
	wpa_s->dpp_auth = NULL;
}


static void
wpas_dpp_rx_reconfig_announcement(struct wpa_supplicant *wpa_s, const u8 *src,
				  const u8 *hdr, const u8 *buf, size_t len,
				  unsigned int freq, unsigned int freq_offset)
{
	const u8 *csign_hash, *fcgroup, *a_nonce, *e_id;
	u16 csign_hash_len, fcgroup_len, a_nonce_len, e_id_len;
	struct dpp_configurator *conf;
	struct dpp_authentication *auth;
	unsigned int wait_time, max_wait_time;
	u16 group;

	if (!wpa_s->dpp)
		return;

	if (wpa_s->dpp_auth) {
		wpa_printf(MSG_INFO,
			   "DPP: Ignore Reconfig Announcement during ongoing Authentication");
		return;
	}

	wpa_printf(MSG_DEBUG, "DPP: Reconfig Announcement from " MACSTR,
		   MAC2STR(src));

	csign_hash = dpp_get_attr(buf, len, DPP_ATTR_C_SIGN_KEY_HASH,
				  &csign_hash_len);
	if (!csign_hash || csign_hash_len != SHA256_MAC_LEN) {
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_FAIL
			"Missing or invalid required Configurator C-sign key Hash attribute");
		return;
	}
	wpa_hexdump(MSG_MSGDUMP, "DPP: Configurator C-sign key Hash (kid)",
		    csign_hash, csign_hash_len);
	conf = dpp_configurator_find_kid(wpa_s->dpp, csign_hash);
	if (!conf) {
		wpa_printf(MSG_INFO,
			   "DPP: No matching Configurator information found");
		return;
	}

	fcgroup = dpp_get_attr(buf, len, DPP_ATTR_FINITE_CYCLIC_GROUP,
			       &fcgroup_len);
	if (!fcgroup || fcgroup_len != 2) {
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_FAIL
			"Missing or invalid required Finite Cyclic Group attribute");
		return;
	}
	group = WPA_GET_LE16(fcgroup);
	wpa_printf(MSG_DEBUG, "DPP: Enrollee finite cyclic group: %u", group);

	a_nonce = dpp_get_attr(buf, len, DPP_ATTR_A_NONCE, &a_nonce_len);
	e_id = dpp_get_attr(buf, len, DPP_ATTR_E_PRIME_ID, &e_id_len);

	auth = dpp_reconfig_init(wpa_s->dpp, wpa_s, conf, freq, group,
				 a_nonce, a_nonce_len, e_id, e_id_len);
	if (!auth)
		return;
	wpas_dpp_set_testing_options(wpa_s, auth);
	if (dpp_set_configurator(auth, wpa_s->dpp_configurator_params) < 0) {
		dpp_auth_deinit(auth);
		return;
	}

	os_memcpy(auth->peer_mac_addr, src, ETH_ALEN);
	dpp_session_begin(wpa_s, &auth->sess, DPP_METHOD_RECONFIG,
			  DPP_ROLE_CONFIGURATOR);
	dpp_session_note_peer(&auth->sess, src);
	dpp_session_progress(&auth->sess, DPP_STAGE_AUTH_REQ);
	wpa_s->dpp_auth = auth;

	wpa_s->dpp_in_response_listen = 0;
	wpa_s->dpp_auth_ok_on_ack = 0;
	wait_time = wpa_s->max_remain_on_chan;
	max_wait_time = wpa_s->dpp_resp_wait_time ?
		wpa_s->dpp_resp_wait_time : 2000;
	if (wait_time > max_wait_time)
		wait_time = max_wait_time;
	wait_time += 10; /* give the driver some extra time to complete */
	eloop_register_timeout(wait_time / 1000, (wait_time % 1000) * 1000,
			       wpas_dpp_reconfig_reply_wait_timeout,
			       wpa_s, NULL);
	wait_time -= 10;

	wpas_dpp_stop_listen_for_tx(wpa_s, freq, freq_offset, wait_time);

	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_TX "dst=" MACSTR
		" freq=%u freq_offset=%u chan=%d type=%d type_str=%s",
		MAC2STR(src), freq, freq_offset,
		ieee80211_freq_to_display_chan(freq, freq_offset, wpa_s->conf->country),
		DPP_PA_RECONFIG_AUTH_REQ,
		dpp_pa_frame_type_txt(DPP_PA_RECONFIG_AUTH_REQ));
	if (offchannel_send_action(wpa_s, freq, freq_offset, src, wpa_s->own_addr, broadcast,
				   wpabuf_head(auth->reconfig_req_msg),
				   wpabuf_len(auth->reconfig_req_msg),
				   wait_time, wpas_dpp_tx_status, 0) < 0) {
		dpp_session_end(wpa_s, &auth->sess, DPP_RESULT_FRAME_TX_FAILED);
		dpp_auth_deinit(wpa_s->dpp_auth);
		wpa_s->dpp_auth = NULL;
	}
}


static void
wpas_dpp_rx_reconfig_auth_req(struct wpa_supplicant *wpa_s, const u8 *src,
			      const u8 *hdr, const u8 *buf, size_t len,
			      unsigned int freq, unsigned int freq_offset)
{
	struct wpa_ssid *ssid;
	struct dpp_authentication *auth;

	wpa_printf(MSG_DEBUG, "DPP: Reconfig Authentication Request from "
		   MACSTR, MAC2STR(src));

	if (!wpa_s->dpp)
		return;
	if (wpa_s->dpp_auth) {
		wpa_printf(MSG_INFO,
			   "DPP: Not ready for reconfiguration - pending authentication exchange in progress");
		return;
	}
	if (!wpa_s->dpp_reconfig_ssid) {
		wpa_printf(MSG_INFO,
			   "DPP: Not ready for reconfiguration - not requested");
		return;
	}
	for (ssid = wpa_s->conf->ssid; ssid; ssid = ssid->next) {
		if (ssid == wpa_s->dpp_reconfig_ssid &&
		    ssid->id == wpa_s->dpp_reconfig_ssid_id)
			break;
	}
	if (!ssid || !ssid->dpp_connector || !ssid->dpp_netaccesskey ||
	    !ssid->dpp_csign) {
		wpa_printf(MSG_INFO,
			   "DPP: Not ready for reconfiguration - no matching network profile with Connector found");
		return;
	}

	auth = dpp_reconfig_auth_req_rx(wpa_s->dpp, wpa_s, ssid->dpp_connector,
					ssid->dpp_netaccesskey,
					ssid->dpp_netaccesskey_len,
					ssid->dpp_csign, ssid->dpp_csign_len,
					freq, freq_offset, hdr, buf, len);
	if (!auth)
		return;
	os_memcpy(auth->peer_mac_addr, src, ETH_ALEN);
	if (!dpp_session_adopt(wpa_s, &auth->sess, &wpa_s->dpp_chirp_sess, src))
		dpp_session_begin(wpa_s, &auth->sess, DPP_METHOD_RECONFIG,
				  DPP_ROLE_ENROLLEE);
	dpp_session_note_peer(&auth->sess, src);
	dpp_session_progress(&auth->sess, DPP_STAGE_AUTH_REQ);
	wpa_s->dpp_auth = auth;

	wpas_dpp_chirp_stop(wpa_s);

	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_TX "dst=" MACSTR
		" freq=%u freq_offset=%u chan=%d type=%d type_str=%s",
		MAC2STR(src), freq, freq_offset,
		ieee80211_freq_to_display_chan(freq, freq_offset, wpa_s->conf->country),
		DPP_PA_RECONFIG_AUTH_RESP,
		dpp_pa_frame_type_txt(DPP_PA_RECONFIG_AUTH_RESP));
	if (offchannel_send_action(wpa_s, freq, freq_offset, src, wpa_s->own_addr, broadcast,
				   wpabuf_head(auth->reconfig_resp_msg),
				   wpabuf_len(auth->reconfig_resp_msg),
				   500, wpas_dpp_tx_status, 0) < 0) {
		dpp_session_end(wpa_s, &auth->sess, DPP_RESULT_FRAME_TX_FAILED);
		dpp_auth_deinit(wpa_s->dpp_auth);
		wpa_s->dpp_auth = NULL;
	}
}


static void
wpas_dpp_rx_reconfig_auth_resp(struct wpa_supplicant *wpa_s, const u8 *src,
			       const u8 *hdr, const u8 *buf, size_t len,
			       unsigned int freq, unsigned int freq_offset)
{
	struct dpp_authentication *auth = wpa_s->dpp_auth;
	struct wpabuf *conf;

	wpa_printf(MSG_DEBUG, "DPP: Reconfig Authentication Response from "
		   MACSTR, MAC2STR(src));

	if (!auth || !auth->reconfig || !auth->configurator) {
		wpa_printf(MSG_INFO,
			   "DPP: No DPP Reconfig Authentication in progress - drop");
		return;
	}

	if (!ether_addr_equal(src, auth->peer_mac_addr)) {
		wpa_printf(MSG_INFO, "DPP: MAC address mismatch (expected "
			   MACSTR ") - drop", MAC2STR(auth->peer_mac_addr));
		return;
	}

	conf = dpp_reconfig_auth_resp_rx(auth, hdr, buf, len);
	if (!conf)
		return;

	eloop_cancel_timeout(wpas_dpp_reconfig_reply_wait_timeout, wpa_s, NULL);

	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_TX "dst=" MACSTR
		" freq=%u freq_offset=%u chan=%d type=%d type_str=%s",
		MAC2STR(src), freq, freq_offset,
		ieee80211_freq_to_display_chan(freq, freq_offset, wpa_s->conf->country),
		DPP_PA_RECONFIG_AUTH_CONF,
		dpp_pa_frame_type_txt(DPP_PA_RECONFIG_AUTH_CONF));
	if (offchannel_send_action(wpa_s, freq, freq_offset, src, wpa_s->own_addr, broadcast,
				   wpabuf_head(conf), wpabuf_len(conf),
				   500, wpas_dpp_tx_status, 0) < 0) {
		wpabuf_free(conf);
		dpp_session_end(wpa_s, &auth->sess, DPP_RESULT_FRAME_TX_FAILED);
		dpp_auth_deinit(wpa_s->dpp_auth);
		wpa_s->dpp_auth = NULL;
		return;
	}
	wpabuf_free(conf);

	wpas_dpp_start_gas_server(wpa_s);
}


static void
wpas_dpp_rx_reconfig_auth_conf(struct wpa_supplicant *wpa_s, const u8 *src,
			       const u8 *hdr, const u8 *buf, size_t len,
			       unsigned int freq, unsigned int freq_offset)
{
	struct dpp_authentication *auth = wpa_s->dpp_auth;

	wpa_printf(MSG_DEBUG, "DPP: Reconfig Authentication Confirm from "
		   MACSTR, MAC2STR(src));

	if (!auth || !auth->reconfig || auth->configurator) {
		wpa_printf(MSG_INFO,
			   "DPP: No DPP Reconfig Authentication in progress - drop");
		return;
	}

	if (!ether_addr_equal(src, auth->peer_mac_addr)) {
		wpa_printf(MSG_INFO, "DPP: MAC address mismatch (expected "
			   MACSTR ") - drop", MAC2STR(auth->peer_mac_addr));
		return;
	}

	if (dpp_reconfig_auth_conf_rx(auth, hdr, buf, len) < 0)
		return;

	auth->conf_req_tries = 1;
	wpas_dpp_start_gas_client(wpa_s);
}

#endif /* CONFIG_DPP2 */


static void wpas_dpp_rx_peer_disc_resp(struct wpa_supplicant *wpa_s,
				       const u8 *src,
				       const u8 *buf, size_t len)
{
	struct wpa_ssid *ssid;
	const u8 *connector, *trans_id, *status;
	u16 connector_len, trans_id_len, status_len;
#ifdef CONFIG_DPP2
	const u8 *version;
	u16 version_len;
#endif /* CONFIG_DPP2 */
	u8 peer_version = 1;
	struct dpp_introduction intro;
	struct rsn_pmksa_cache_entry *entry;
	struct os_time now;
	struct os_reltime rnow;
	os_time_t expiry;
	unsigned int seconds;
	enum dpp_status_error res;

	wpa_printf(MSG_DEBUG, "DPP: Peer Discovery Response from " MACSTR,
		   MAC2STR(src));
	if (is_zero_ether_addr(wpa_s->dpp_intro_bssid) ||
	    !ether_addr_equal(src, wpa_s->dpp_intro_bssid)) {
		wpa_printf(MSG_INFO, "DPP: Not waiting for response from "
			   MACSTR " - drop", MAC2STR(src));
		return;
	}
	offchannel_send_action_done(wpa_s);

	for (ssid = wpa_s->conf->ssid; ssid; ssid = ssid->next) {
		if (ssid == wpa_s->dpp_intro_network)
			break;
	}
	if (!ssid || !ssid->dpp_connector || !ssid->dpp_netaccesskey ||
	    !ssid->dpp_csign) {
		wpa_printf(MSG_INFO,
			   "DPP: Profile not found for network introduction");
		return;
	}

	os_memset(&intro, 0, sizeof(intro));

	trans_id = dpp_get_attr(buf, len, DPP_ATTR_TRANSACTION_ID,
			       &trans_id_len);
	if (!trans_id || trans_id_len != 1) {
		wpa_printf(MSG_INFO,
			   "DPP: Peer did not include Transaction ID");
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_INTRO "peer=" MACSTR
			" fail=missing_transaction_id", MAC2STR(src));
		goto fail;
	}
	if (trans_id[0] != TRANSACTION_ID) {
		wpa_printf(MSG_INFO,
			   "DPP: Ignore frame with unexpected Transaction ID %u",
			   trans_id[0]);
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_INTRO "peer=" MACSTR
			" fail=transaction_id_mismatch", MAC2STR(src));
		goto fail;
	}

	status = dpp_get_attr(buf, len, DPP_ATTR_STATUS, &status_len);
	if (!status || status_len != 1) {
		wpa_printf(MSG_INFO, "DPP: Peer did not include Status");
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_INTRO "peer=" MACSTR
			" fail=missing_status", MAC2STR(src));
		goto fail;
	}
	if (status[0] != DPP_STATUS_OK) {
		wpa_printf(MSG_INFO,
			   "DPP: Peer rejected network introduction: Status %u",
			   status[0]);
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_INTRO "peer=" MACSTR
			" status=%u", MAC2STR(src), status[0]);
#ifdef CONFIG_DPP2
		wpas_dpp_send_conn_status_result(wpa_s, status[0]);
#endif /* CONFIG_DPP2 */
		goto fail;
	}

	connector = dpp_get_attr(buf, len, DPP_ATTR_CONNECTOR, &connector_len);
	if (!connector) {
		wpa_printf(MSG_INFO,
			   "DPP: Peer did not include its Connector");
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_INTRO "peer=" MACSTR
			" fail=missing_connector", MAC2STR(src));
		goto fail;
	}

	res = dpp_peer_intro(&intro, ssid->dpp_connector,
			     ssid->dpp_netaccesskey,
			     ssid->dpp_netaccesskey_len,
			     ssid->dpp_csign,
			     ssid->dpp_csign_len,
			     connector, connector_len, &expiry, NULL);
	if (res != DPP_STATUS_OK) {
		wpa_printf(MSG_INFO,
			   "DPP: Network Introduction protocol resulted in failure");
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_INTRO "peer=" MACSTR
			" fail=peer_connector_validation_failed", MAC2STR(src));
#ifdef CONFIG_DPP2
		wpas_dpp_send_conn_status_result(wpa_s, res);
#endif /* CONFIG_DPP2 */
		goto fail;
	}

	entry = os_zalloc(sizeof(*entry));
	if (!entry)
		goto fail;
	os_memcpy(entry->aa, src, ETH_ALEN);
	os_memcpy(entry->spa, wpa_s->own_addr, ETH_ALEN);
	os_memcpy(entry->pmkid, intro.pmkid, PMKID_LEN);
	os_memcpy(entry->pmk, intro.pmk, intro.pmk_len);
	entry->pmk_len = intro.pmk_len;
	entry->akmp = WPA_KEY_MGMT_DPP;
#ifdef CONFIG_DPP2
	version = dpp_get_attr(buf, len, DPP_ATTR_PROTOCOL_VERSION,
			       &version_len);
	if (version && version_len >= 1)
		peer_version = version[0];
#ifdef CONFIG_DPP3
	if (intro.peer_version && intro.peer_version >= 2 &&
	    peer_version != intro.peer_version) {
		wpa_printf(MSG_INFO,
			   "DPP: Protocol version mismatch (Connector: %d Attribute: %d",
			   intro.peer_version, peer_version);
		wpas_dpp_send_conn_status_result(wpa_s, DPP_STATUS_NO_MATCH);
		goto fail;
	}
#endif /* CONFIG_DPP3 */
	entry->dpp_pfs = peer_version >= 2;
#endif /* CONFIG_DPP2 */
	if (expiry) {
		os_get_time(&now);
		seconds = expiry - now.sec;
	} else {
		seconds = 86400 * 7;
	}
	os_get_reltime(&rnow);
	entry->expiration = rnow.sec + seconds;
	entry->reauth_time = rnow.sec + seconds;
	entry->network_ctx = ssid;
	wpa_sm_pmksa_cache_add_entry(wpa_s->wpa, entry);

	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_INTRO "peer=" MACSTR
		" status=%u version=%u", MAC2STR(src), status[0], peer_version);

	wpa_printf(MSG_DEBUG,
		   "DPP: Try connection again after successful network introduction");
	if (wpa_supplicant_fast_associate(wpa_s) != 1) {
		wpa_supplicant_cancel_sched_scan(wpa_s);
		wpa_supplicant_req_scan(wpa_s, 0, 0);
	}
fail:
	dpp_peer_intro_deinit(&intro);
}


static int wpas_dpp_allow_ir(struct wpa_supplicant *wpa_s, unsigned int freq)
{
	int i, j;

	if (!wpa_s->hw.modes)
		return -1;

	for (i = 0; i < wpa_s->hw.num_modes; i++) {
		struct hostapd_hw_modes *mode = &wpa_s->hw.modes[i];

		for (j = 0; j < mode->num_channels; j++) {
			struct hostapd_channel_data *chan = &mode->channels[j];

			if (chan->freq != (int) freq)
				continue;

			if (chan->flag & (HOSTAPD_CHAN_DISABLED |
					  HOSTAPD_CHAN_NO_IR |
					  HOSTAPD_CHAN_RADAR))
				continue;

			return 1;
		}
	}

	wpa_printf(MSG_INFO,
		   "DPP: Frequency %u MHz not supported or does not allow PKEX initiation in the current channel list",
		   freq);

	return 0;
}

#ifdef CONFIG_MORSE_5GHZ_MAPPED
static int wpas_s1g_preferred_ht_announce_freq(struct wpa_supplicant *wpa_s)
{
	/* From '6.2.2 Generation of Channel List for Presence Announcement' in
	 * Easy Connect Specification v2.0.0.6.
	 *
	 * Sub-1 GHz: Channel 37 (920.5 MHz) if local regulations permit use of global
	 * operating class 68 (ITU Region 2, Australia, New Zealand, Singapore)
	 * otherwise Channel 1 (863.5 MHz) if local regulations permit use of
	 * global operating class 66 (Europe)
	 */
	int global_op_class = morse_s1g_country_to_global_op_class(wpa_s->conf->country);
	int preferred_ann_chan_s1g =
		(global_op_class == 68) ? 37 :
		(global_op_class == 66) ? 1 : -1;
	int ht_s1g_freq = ieee80211_channel_to_frequency(
		morse_s1g_chan_to_ht_chan(preferred_ann_chan_s1g), NL80211_BAND_5GHZ);

	/* S1G devices masquerading as 5G must convert back to a HT frequency */
	return ht_s1g_freq;
}
#endif


static int wpas_dpp_pkex_next_channel(struct wpa_supplicant *wpa_s,
				      struct dpp_pkex *pkex)
{
#if defined(CONFIG_MORSE_5GHZ_MAPPED)
	int preferred_s1g_ht_freq = wpas_s1g_preferred_ht_announce_freq(wpa_s);

	if (preferred_s1g_ht_freq <= 0 || pkex->freq == (unsigned int) preferred_s1g_ht_freq)
		return -1; /* no more channels to try */
	else if (pkex->freq == 2437)
		pkex->freq = preferred_s1g_ht_freq;
	else
		return -1;
#else
	if (pkex->freq == 2437)
		pkex->freq = 5745;
	else if (pkex->freq == 5745)
		pkex->freq = 5220;
	else if (pkex->freq == 5220)
		pkex->freq = 60480;
#ifdef CONFIG_IEEE80211AH
	else if (pkex->freq == 60480)
		pkex->freq = 863, pkex->freq_offset = 500;
	else if (pkex->freq == 863 && pkex->freq_offset == 500)
		pkex->freq = 920, pkex->freq_offset = 500;
#endif
	else
		return -1; /* no more channels to try */
#endif /* CONFIG_MORSE_5GHZ_MAPPED */

	if (wpas_dpp_allow_ir(wpa_s, pkex->freq) == 1) {
		wpa_printf(MSG_DEBUG, "DPP: Try to initiate on %u MHz",
			   pkex->freq);
		return 0;
	}

	/* Could not use this channel - try the next one */
	return wpas_dpp_pkex_next_channel(wpa_s, pkex);
}


static void wpas_dpp_pkex_clear_code(struct wpa_supplicant *wpa_s)
{
	if (!wpa_s->dpp_pkex_code && !wpa_s->dpp_pkex_identifier)
		return;

	/* Delete PKEX code and identifier on successful completion of
	 * PKEX. We are not supposed to reuse these without being
	 * explicitly requested to perform PKEX again. */
	wpa_printf(MSG_DEBUG, "DPP: Delete PKEX code/identifier");
	os_free(wpa_s->dpp_pkex_code);
	wpa_s->dpp_pkex_code = NULL;
	os_free(wpa_s->dpp_pkex_identifier);
	wpa_s->dpp_pkex_identifier = NULL;

}


#ifdef CONFIG_DPP2
static int wpas_dpp_pkex_done(void *ctx, void *conn,
			      struct dpp_bootstrap_info *peer_bi)
{
	struct wpa_supplicant *wpa_s = ctx;
	char cmd[500];
	const char *pos;
	u8 allowed_roles = DPP_CAPAB_CONFIGURATOR;
	struct dpp_bootstrap_info *own_bi = NULL;
	struct dpp_authentication *auth;

	wpas_dpp_pkex_clear_code(wpa_s);

	os_snprintf(cmd, sizeof(cmd), " peer=%u %s", peer_bi->id,
		    wpa_s->dpp_pkex_auth_cmd ? wpa_s->dpp_pkex_auth_cmd : "");
	wpa_printf(MSG_DEBUG, "DPP: Start authentication after PKEX (cmd: %s)",
		   cmd);

	pos = os_strstr(cmd, " own=");
	if (pos) {
		pos += 5;
		own_bi = dpp_bootstrap_get_id(wpa_s->dpp, atoi(pos));
		if (!own_bi) {
			wpa_printf(MSG_INFO,
				   "DPP: Could not find bootstrapping info for the identified local entry");
			return -1;
		}

		if (peer_bi->curve != own_bi->curve) {
			wpa_printf(MSG_INFO,
				   "DPP: Mismatching curves in bootstrapping info (peer=%s own=%s)",
				   peer_bi->curve->name, own_bi->curve->name);
			return -1;
		}
	}

	pos = os_strstr(cmd, " role=");
	if (pos) {
		pos += 6;
		if (os_strncmp(pos, "configurator", 12) == 0)
			allowed_roles = DPP_CAPAB_CONFIGURATOR;
		else if (os_strncmp(pos, "enrollee", 8) == 0)
			allowed_roles = DPP_CAPAB_ENROLLEE;
		else if (os_strncmp(pos, "either", 6) == 0)
			allowed_roles = DPP_CAPAB_CONFIGURATOR |
				DPP_CAPAB_ENROLLEE;
		else
			return -1;
	}

	auth = dpp_auth_init(wpa_s->dpp, wpa_s, peer_bi, own_bi, allowed_roles,
			     0, wpa_s->hw.modes, wpa_s->hw.num_modes);
	if (!auth)
		return -1;

	wpas_dpp_set_testing_options(wpa_s, auth);
	if (dpp_set_configurator(auth, cmd) < 0) {
		dpp_auth_deinit(auth);
		return -1;
	}

	return dpp_tcp_auth(wpa_s->dpp, conn, auth, wpa_s->conf->dpp_name,
			    DPP_NETROLE_STA,
			    wpa_s->conf->dpp_mud_url,
			    wpa_s->conf->dpp_extra_conf_req_name,
			    wpa_s->conf->dpp_extra_conf_req_value,
			    wpas_dpp_process_conf_obj,
			    wpas_dpp_tcp_msg_sent);
}
#endif /* CONFIG_DPP2 */


static int wpas_dpp_pkex_init(struct wpa_supplicant *wpa_s,
			      enum dpp_pkex_ver ver,
			      const struct hostapd_ip_addr *ipaddr,
			      int tcp_port)
{
	struct dpp_pkex *pkex;
	struct wpabuf *msg;
	unsigned int wait_time;
	bool v2 = ver != PKEX_VER_ONLY_1;

	wpa_printf(MSG_DEBUG, "DPP: Initiating PKEXv%d", v2 ? 2 : 1);
	if (wpa_s->dpp_pkex)
		dpp_session_end(wpa_s, &wpa_s->dpp_pkex->sess,
				DPP_RESULT_REPLACED_BY_PKEX);
	dpp_pkex_free(wpa_s->dpp_pkex);
	wpa_s->dpp_pkex = NULL;
	pkex = dpp_pkex_init(wpa_s, wpa_s->dpp_pkex_bi, wpa_s->own_addr,
			     wpa_s->dpp_pkex_identifier,
			     wpa_s->dpp_pkex_code, wpa_s->dpp_pkex_code_len,
			     v2);
	if (!pkex)
		return -1;
	pkex->forced_ver = ver != PKEX_VER_AUTO;
	/* Always a new session: the push button flow initiates its PKEX in
	 * wpas_dpp_rx_pb_presence_announcement(), never here. */
	dpp_session_begin(wpa_s, &pkex->sess, DPP_METHOD_PKEX,
			  DPP_ROLE_ENROLLEE);
	dpp_session_progress(&pkex->sess, DPP_STAGE_PKEX_EXCHANGE);
	if (wpa_s->dpp_pkex_bi)
		dpp_session_note_bootstrap_id_own(&pkex->sess,
						  wpa_s->dpp_pkex_bi->id);

	if (ipaddr) {
#if defined(CONFIG_DPP2) && !defined(MM_IOT_DPP_DISABLE_TCP)
		return dpp_tcp_pkex_init(wpa_s->dpp, pkex, ipaddr, tcp_port,
					 wpa_s, wpa_s, wpas_dpp_pkex_done);
#else /* CONFIG_DPP2 */
		return -1;
#endif /* CONFIG_DPP2 */
	}

	wpa_s->dpp_pkex = pkex;
	msg = pkex->exchange_req;
	wait_time = wpa_s->max_remain_on_chan;
	if (wait_time > 2000)
		wait_time = 2000;
	pkex->freq = 2437;
	pkex->freq_offset = 0;
	if (!wpas_dpp_allow_ir(wpa_s, pkex->freq)) {
		if (wpas_dpp_pkex_next_channel(wpa_s, pkex) < 0) {
			wpa_printf(MSG_INFO, "DPP: Could not initiate (no channels to try)");
			return -1;
		}
	}
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_TX "dst=" MACSTR
		" freq=%u freq_offset=%u chan=%d type=%d type_str=%s",
		MAC2STR(broadcast), pkex->freq, pkex->freq_offset,
		ieee80211_freq_to_display_chan(pkex->freq, pkex->freq_offset,
					       wpa_s->conf->country),
		v2 ? DPP_PA_PKEX_EXCHANGE_REQ :
		DPP_PA_PKEX_V1_EXCHANGE_REQ,
		dpp_pa_frame_type_txt(v2 ? DPP_PA_PKEX_EXCHANGE_REQ :
				      DPP_PA_PKEX_V1_EXCHANGE_REQ));
	offchannel_send_action(wpa_s, pkex->freq, pkex->freq_offset, broadcast,
			       wpa_s->own_addr, broadcast,
			       wpabuf_head(msg), wpabuf_len(msg),
			       wait_time, wpas_dpp_tx_pkex_status, 0);
	if (wait_time == 0)
		wait_time = 2000;
	pkex->exch_req_wait_time = wait_time;
	pkex->exch_req_tries = 1;

	return 0;
}


static void wpas_dpp_pkex_retry_timeout(void *eloop_ctx, void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;
	struct dpp_pkex *pkex = wpa_s->dpp_pkex;

	if (!pkex || !pkex->exchange_req)
		return;
	if (pkex->exch_req_tries >= 5) {
		if (wpas_dpp_pkex_next_channel(wpa_s, pkex) < 0) {
#ifdef CONFIG_DPP3
			if (pkex->v2 && !pkex->forced_ver) {
				wpa_printf(MSG_INFO,
					   "DPP: Fall back to PKEXv1");
				wpas_dpp_pkex_init(wpa_s, PKEX_VER_ONLY_1,
						   NULL, 0);
				return;
			}
#endif /* CONFIG_DPP3 */
			wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_FAIL
				"No response from PKEX peer");
			dpp_session_end(wpa_s, &pkex->sess,
					DPP_RESULT_PKEX_NO_RESPONSE);
			dpp_pkex_free(pkex);
			wpa_s->dpp_pkex = NULL;
			return;
		}
		pkex->exch_req_tries = 0;
	}

	pkex->exch_req_tries++;
	wpa_printf(MSG_INFO, "DPP: Retransmit PKEX Exchange Request (try %u)",
		   pkex->exch_req_tries);
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_TX "dst=" MACSTR
		" freq=%u freq_offset=%u chan=%d type=%d type_str=%s",
		MAC2STR(broadcast), pkex->freq, pkex->freq_offset,
		ieee80211_freq_to_display_chan(pkex->freq, pkex->freq_offset,
					       wpa_s->conf->country),
		pkex->v2 ? DPP_PA_PKEX_EXCHANGE_REQ :
		DPP_PA_PKEX_V1_EXCHANGE_REQ,
		dpp_pa_frame_type_txt(pkex->v2 ? DPP_PA_PKEX_EXCHANGE_REQ :
				      DPP_PA_PKEX_V1_EXCHANGE_REQ));
	offchannel_send_action(wpa_s, pkex->freq, pkex->freq_offset, broadcast,
			       wpa_s->own_addr, broadcast,
			       wpabuf_head(pkex->exchange_req),
			       wpabuf_len(pkex->exchange_req),
			       pkex->exch_req_wait_time,
			       wpas_dpp_tx_pkex_status, 0);
}

static struct dpp_bootstrap_info *
wpas_dpp_pkex_finish(struct wpa_supplicant *wpa_s, const u8 *peer,
		     unsigned int freq, unsigned int freq_offset)
{
	struct dpp_bootstrap_info *bi;

	wpas_dpp_pkex_clear_code(wpa_s);
	dpp_session_progress(&wpa_s->dpp_pkex->sess, DPP_STAGE_PKEX_DONE);
	dpp_session_adopt(wpa_s, &wpa_s->dpp_handover_sess,
			  &wpa_s->dpp_pkex->sess, peer);
	dpp_session_note_peer(&wpa_s->dpp_handover_sess, peer);
	bi = dpp_pkex_finish(wpa_s->dpp, wpa_s->dpp_pkex, peer, freq, freq_offset);
	if (!bi)
		return NULL;

	wpa_s->dpp_pkex = NULL;

#ifdef CONFIG_DPP3
	if (wpa_s->dpp_pb_bi && !wpa_s->dpp_pb_configurator &&
	    os_memcmp(bi->pubkey_hash_chirp, wpa_s->dpp_pb_init_hash,
		      SHA256_MAC_LEN) != 0) {
		char id[20];

		wpa_printf(MSG_INFO,
			   "DPP: Peer bootstrap key from PKEX does not match PB announcement response hash");
		wpa_hexdump(MSG_DEBUG,
			    "DPP: Peer provided bootstrap key hash(chirp) from PB PKEX",
			    bi->pubkey_hash_chirp, SHA256_MAC_LEN);
		wpa_hexdump(MSG_DEBUG,
			    "DPP: Peer provided bootstrap key hash(chirp) from PB announcement response",
			    wpa_s->dpp_pb_init_hash, SHA256_MAC_LEN);

		os_snprintf(id, sizeof(id), "%u", bi->id);
		dpp_bootstrap_remove(wpa_s->dpp, id);
		wpas_dpp_push_button_stop(wpa_s);
		return NULL;
	}
#endif /* CONFIG_DPP3 */

	return bi;
}


static void
wpas_dpp_tx_pkex_status(struct wpa_supplicant *wpa_s,
			unsigned int freq, unsigned int freq_offset,
			const u8 *dst,
			const u8 *src, const u8 *bssid,
			const u8 *data, size_t data_len,
			enum offchannel_send_action_result result)
{
	const char *res_txt;
	struct dpp_pkex *pkex = wpa_s->dpp_pkex;
	struct dpp_session *sess;
	u8 pa_type = data_len > 7 ? data[7] : 0xff;

	res_txt = result == OFFCHANNEL_SEND_ACTION_SUCCESS ? "SUCCESS" :
		(result == OFFCHANNEL_SEND_ACTION_NO_ACK ? "no-ACK" :
		 "FAILED");
	wpa_printf(MSG_DEBUG, "DPP: TX status: freq=%u freq_offset=%u"
		   " dst=" MACSTR " result=%s (PKEX)",
		   freq, freq_offset, MAC2STR(dst), res_txt);
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_TX_STATUS "dst=" MACSTR
		" freq=%u freq_offset=%u chan=%d result=%s",
		MAC2STR(dst), freq, freq_offset,
		ieee80211_freq_to_display_chan(freq, freq_offset, wpa_s->conf->country),
		res_txt);

	sess = wpas_dpp_frame_sess(wpa_s, dst, pa_type);
	dpp_session_note_tx(sess, dst, wpas_dpp_sess_freq_khz(freq, freq_offset),
			     wpas_dpp_tx_status_to_session(result),
			     wpa_s->conf->country);

	if (!pkex) {
		wpa_printf(MSG_DEBUG,
			   "DPP: Ignore TX status since there is no ongoing PKEX exchange");
		return;
	}

	if (pkex->failed) {
		wpa_printf(MSG_DEBUG,
			   "DPP: Terminate PKEX exchange due to an earlier error");
		if (pkex->t > pkex->own_bi->pkex_t)
			pkex->own_bi->pkex_t = pkex->t;
		dpp_session_end(wpa_s, &pkex->sess,
				DPP_RESULT_PKEX_CODE_MISMATCH);
		dpp_pkex_free(pkex);
		wpa_s->dpp_pkex = NULL;
		return;
	}

	if (pkex->exch_req_wait_time && pkex->exchange_req) {
		/* Wait for PKEX Exchange Response frame and retry request if
		 * no response is seen. */
		eloop_cancel_timeout(wpas_dpp_pkex_retry_timeout, wpa_s, NULL);
		eloop_register_timeout(pkex->exch_req_wait_time / 1000,
				       (pkex->exch_req_wait_time % 1000) * 1000,
				       wpas_dpp_pkex_retry_timeout, wpa_s,
				       NULL);
	}

	if (result == OFFCHANNEL_SEND_ACTION_SUCCESS && wpa_s->dpp_pkex_wait_auth_req)
		wpas_dpp_pkex_finish(wpa_s, dst, freq, freq_offset);
}


static void
wpas_dpp_rx_pkex_exchange_req(struct wpa_supplicant *wpa_s, const u8 *src,
			      const u8 *buf, size_t len, unsigned int freq,
			      unsigned int freq_offset, bool v2)
{
	struct wpabuf *msg;
	unsigned int wait_time;
	bool generate_new_pkex;
	const u8 *attr_key;
	u16 attr_key_len = 0;

	wpa_printf(MSG_DEBUG, "DPP: PKEX Exchange Request from " MACSTR,
		   MAC2STR(src));

	if (wpa_s->dpp_pkex_ver == PKEX_VER_ONLY_1 && v2) {
		wpa_printf(MSG_INFO,
			   "DPP: Ignore PKEXv2 Exchange Request when configured to be PKEX v1 only");
		return;
	}
	if (wpa_s->dpp_pkex_ver == PKEX_VER_ONLY_2 && !v2) {
		wpa_printf(MSG_INFO,
			   "DPP: Ignore PKEXv1 Exchange Request when configured to be PKEX v2 only");
		return;
	}

	/* TODO: Support multiple PKEX codes by iterating over all the enabled
	 * values here */

	if (!wpa_s->dpp_pkex_code || !wpa_s->dpp_pkex_bi) {
		wpa_printf(MSG_INFO,
			   "DPP: No PKEX code configured - ignore request");
		return;
	}

#if defined(CONFIG_DPP2) && !defined(MM_IOT_DPP_DISABLE_TCP)
	if (dpp_controller_is_own_pkex_req(wpa_s->dpp, buf, len)) {
		wpa_printf(MSG_DEBUG,
			   "DPP: PKEX Exchange Request is from local Controller - ignore request");
		return;
	}
#endif /* CONFIG_DPP2 */

	if (wpa_s->dpp_pkex && memcmp(src, wpa_s->dpp_pkex->peer_mac, ETH_ALEN)) {
		/* TODO: Support parallel operations */
		wpa_printf(MSG_INFO,
			   "DPP: Already in PKEX session - ignore new request");
		return;
	}

	generate_new_pkex = true;
	if (wpa_s->dpp_pkex) {
		attr_key_len = 0;
		attr_key = dpp_get_attr(buf, len, DPP_ATTR_ENCRYPTED_KEY, &attr_key_len);
		if (attr_key &&
		    !dpp_pkex_invalid_key_attr_len(attr_key_len) &&
		    !os_memcmp(wpa_s->dpp_pkex->Mx, attr_key, attr_key_len / 2))
			generate_new_pkex = false;
	}

	if (generate_new_pkex) {
		wpa_s->dpp_pkex = dpp_pkex_rx_exchange_req(wpa_s, wpa_s->dpp_pkex_bi,
					wpa_s->own_addr, src,
					wpa_s->dpp_pkex_identifier,
					wpa_s->dpp_pkex_code,
					wpa_s->dpp_pkex_code_len,
					buf, len, v2);

		if (!wpa_s->dpp_pkex) {
			wpa_printf(MSG_INFO,
				   "DPP: Failed to process the request - ignore it");
			return;
		}
		if (!wpas_dpp_pkex_is_pb(wpa_s) ||
		    !dpp_session_adopt(wpa_s, &wpa_s->dpp_pkex->sess,
				       &wpa_s->dpp_pb_sess, src))
			dpp_session_begin(wpa_s, &wpa_s->dpp_pkex->sess,
					  DPP_METHOD_PKEX, DPP_ROLE_ENROLLEE);
		dpp_session_note_peer(&wpa_s->dpp_pkex->sess, src);
		dpp_session_progress(&wpa_s->dpp_pkex->sess,
				     DPP_STAGE_PKEX_EXCHANGE);
		if (wpa_s->dpp_pkex_bi)
			dpp_session_note_bootstrap_id_own(&wpa_s->dpp_pkex->sess,
							  wpa_s->dpp_pkex_bi->id);
	} else {
		wpa_printf(MSG_DEBUG,
			   "DPP: Using previously generated PKEX Exchange Response");
	}

#ifdef CONFIG_DPP3
	if (wpa_s->dpp_pb_bi && wpa_s->dpp_pb_announcement) {
		wpa_printf(MSG_DEBUG,
			   "DPP: Started PB PKEX (no more PB announcements)");
		eloop_cancel_timeout(wpas_dpp_pb_discovery_t2e, wpa_s, NULL);
		wpabuf_free(wpa_s->dpp_pb_announcement);
		wpa_s->dpp_pb_announcement = NULL;
	}
#endif /* CONFIG_DPP3 */
	wpa_s->dpp_pkex_wait_auth_req = false;
	msg = wpa_s->dpp_pkex->exchange_resp;
	wait_time = wpa_s->max_remain_on_chan;
	if (wait_time > 2000)
		wait_time = 2000;
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_TX "dst=" MACSTR
		" freq=%u freq_offset=%u chan=%d type=%d type_str=%s",
		MAC2STR(src), freq, freq_offset,
		ieee80211_freq_to_display_chan(freq, freq_offset, wpa_s->conf->country),
		DPP_PA_PKEX_EXCHANGE_RESP,
		dpp_pa_frame_type_txt(DPP_PA_PKEX_EXCHANGE_RESP));
	offchannel_send_action(wpa_s, freq, freq_offset,
			       src, wpa_s->own_addr, broadcast,
			       wpabuf_head(msg), wpabuf_len(msg),
			       wait_time, wpas_dpp_tx_pkex_status, 0);
}


static void
wpas_dpp_rx_pkex_exchange_resp(struct wpa_supplicant *wpa_s, const u8 *src,
			       const u8 *buf, size_t len, unsigned int freq,
			       unsigned int freq_offset)
{
	struct wpabuf *msg;
	unsigned int wait_time;

	wpa_printf(MSG_DEBUG, "DPP: PKEX Exchange Response from " MACSTR,
		   MAC2STR(src));

	/* TODO: Support multiple PKEX codes by iterating over all the enabled
	 * values here */

	if (!wpa_s->dpp_pkex || !wpa_s->dpp_pkex->initiator ||
	    wpa_s->dpp_pkex->exchange_done) {
		wpa_printf(MSG_INFO, "DPP: No matching PKEX session");
		return;
	}

	eloop_cancel_timeout(wpas_dpp_pkex_retry_timeout, wpa_s, NULL);
	wpa_s->dpp_pkex->exch_req_wait_time = 0;

	msg = dpp_pkex_rx_exchange_resp(wpa_s->dpp_pkex, src, buf, len);
	if (!msg) {
		wpa_printf(MSG_INFO, "DPP: Failed to process the response");
		return;
	}

	wpa_printf(MSG_DEBUG, "DPP: Send PKEX Commit-Reveal Request to " MACSTR,
		   MAC2STR(src));

	wait_time = wpa_s->max_remain_on_chan;
	if (wait_time > 2000)
		wait_time = 2000;
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_TX "dst=" MACSTR
		" freq=%u freq_offset=%u chan=%d type=%d type_str=%s",
		MAC2STR(src), freq, freq_offset,
		ieee80211_freq_to_display_chan(freq, freq_offset, wpa_s->conf->country),
		DPP_PA_PKEX_COMMIT_REVEAL_REQ,
		dpp_pa_frame_type_txt(DPP_PA_PKEX_COMMIT_REVEAL_REQ));
	offchannel_send_action(wpa_s, freq, freq_offset, src, wpa_s->own_addr,
			       broadcast,
			       wpabuf_head(msg), wpabuf_len(msg),
			       wait_time, wpas_dpp_tx_pkex_status, 0);
	wpabuf_free(msg);
}



static void
wpas_dpp_rx_pkex_commit_reveal_req(struct wpa_supplicant *wpa_s, const u8 *src,
				   const u8 *hdr, const u8 *buf, size_t len,
				   unsigned int freq, unsigned int freq_offset)
{
	struct wpabuf *msg;
	unsigned int wait_time;
	struct dpp_pkex *pkex = wpa_s->dpp_pkex;

	wpa_printf(MSG_DEBUG, "DPP: PKEX Commit-Reveal Request from " MACSTR,
		   MAC2STR(src));

	if (!pkex || pkex->initiator || !pkex->exchange_done) {
		wpa_printf(MSG_INFO, "DPP: No matching PKEX session");
		return;
	}

	msg = dpp_pkex_rx_commit_reveal_req(pkex, hdr, buf, len);
	if (!msg) {
		wpa_printf(MSG_INFO, "DPP: Failed to process the request");
		if (pkex->failed) {
			wpa_printf(MSG_DEBUG, "DPP: Terminate PKEX exchange");
			if (pkex->t > pkex->own_bi->pkex_t)
				pkex->own_bi->pkex_t = pkex->t;
			dpp_session_end(wpa_s, &pkex->sess,
					DPP_RESULT_PKEX_CODE_MISMATCH);
			dpp_pkex_free(wpa_s->dpp_pkex);
			wpa_s->dpp_pkex = NULL;
		}
		return;
	}

	wpa_printf(MSG_DEBUG, "DPP: Send PKEX Commit-Reveal Response to "
		   MACSTR, MAC2STR(src));

	wait_time = wpa_s->max_remain_on_chan;
	if (wait_time > 2000)
		wait_time = 2000;
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_TX "dst=" MACSTR
		" freq=%u freq_offset=%u chan=%d type=%d type_str=%s",
		MAC2STR(src), freq, freq_offset,
		ieee80211_freq_to_display_chan(freq, freq_offset, wpa_s->conf->country),
		DPP_PA_PKEX_COMMIT_REVEAL_RESP,
		dpp_pa_frame_type_txt(DPP_PA_PKEX_COMMIT_REVEAL_RESP));
	offchannel_send_action(wpa_s, freq, freq_offset, src, wpa_s->own_addr,
			       broadcast,
			       wpabuf_head(msg), wpabuf_len(msg),
			       wait_time, wpas_dpp_tx_pkex_status, 0);
	wpabuf_free(msg);

	wpa_s->dpp_pkex_wait_auth_req = true;
}


static void
wpas_dpp_rx_pkex_commit_reveal_resp(struct wpa_supplicant *wpa_s, const u8 *src,
				    const u8 *hdr, const u8 *buf, size_t len,
				    unsigned int freq, unsigned int freq_offset)
{
	int res;
	struct dpp_bootstrap_info *bi;
	struct dpp_pkex *pkex = wpa_s->dpp_pkex;
	char cmd[500];

	wpa_printf(MSG_DEBUG, "DPP: PKEX Commit-Reveal Response from " MACSTR,
		   MAC2STR(src));

	if (!pkex || !pkex->initiator || !pkex->exchange_done) {
		wpa_printf(MSG_INFO, "DPP: No matching PKEX session");
		return;
	}

	res = dpp_pkex_rx_commit_reveal_resp(pkex, hdr, buf, len);
	if (res < 0) {
		wpa_printf(MSG_INFO, "DPP: Failed to process the response");
		return;
	}

	bi = wpas_dpp_pkex_finish(wpa_s, src, freq, freq_offset);
	if (!bi)
		return;

#ifdef CONFIG_DPP3
	if (wpa_s->dpp_pb_bi && wpa_s->dpp_pb_configurator &&
	    os_memcmp(bi->pubkey_hash_chirp, wpa_s->dpp_pb_resp_hash,
		      SHA256_MAC_LEN) != 0) {
		char id[20];

		wpa_printf(MSG_INFO,
			   "DPP: Peer bootstrap key from PKEX does not match PB announcement hash");
		wpa_hexdump(MSG_DEBUG,
			    "DPP: Peer provided bootstrap key hash(chirp) from PB PKEX",
			    bi->pubkey_hash_chirp, SHA256_MAC_LEN);
		wpa_hexdump(MSG_DEBUG,
			    "DPP: Peer provided bootstrap key hash(chirp) from PB announcement",
			    wpa_s->dpp_pb_resp_hash, SHA256_MAC_LEN);

		os_snprintf(id, sizeof(id), "%u", bi->id);
		dpp_bootstrap_remove(wpa_s->dpp, id);
		wpas_dpp_push_button_stop(wpa_s);
		return;
	}
#endif /* CONFIG_DPP3 */

	os_snprintf(cmd, sizeof(cmd), " peer=%u %s",
		    bi->id,
		    wpa_s->dpp_pkex_auth_cmd ? wpa_s->dpp_pkex_auth_cmd : "");
	wpa_printf(MSG_DEBUG,
		   "DPP: Start authentication after PKEX with parameters: %s",
		   cmd);
	if (wpas_dpp_auth_init(wpa_s, cmd) < 0) {
		wpa_printf(MSG_DEBUG,
			   "DPP: Authentication initialization failed");
		offchannel_send_action_done(wpa_s);
		dpp_session_end(wpa_s, &wpa_s->dpp_handover_sess,
				DPP_RESULT_AUTH_INIT_FAILED);
		return;
	}
}


#ifdef CONFIG_DPP3

static void wpas_dpp_pb_pkex_init(struct wpa_supplicant *wpa_s,
				  unsigned int freq, unsigned int freq_offset,
				  const u8 *src, const u8 *r_hash)
{
	struct dpp_pkex *pkex;
	struct wpabuf *msg;
	unsigned int wait_time;
	size_t len;

	if (wpa_s->dpp_pkex) {
		wpa_printf(MSG_DEBUG,
			   "DPP: Sending previously generated PKEX Exchange Request to "
			   MACSTR, MAC2STR(src));
		msg = wpa_s->dpp_pkex->exchange_req;
		wait_time = wpa_s->max_remain_on_chan;
		if (wait_time > 2000)
			wait_time = 2000;
		offchannel_send_action(wpa_s, freq, freq_offset, src,
				       wpa_s->own_addr, broadcast,
				       wpabuf_head(msg), wpabuf_len(msg),
				       wait_time, wpas_dpp_tx_pkex_status, 0);
		return;
	}

	wpa_printf(MSG_DEBUG, "DPP: Initiate PKEX for push button with "
		   MACSTR, MAC2STR(src));

	if (!wpa_s->dpp_pb_cmd) {
		wpa_printf(MSG_INFO,
			   "DPP: No configuration to provision as push button Configurator");
		wpas_dpp_push_button_stop(wpa_s);
		return;
	}

	wpa_s->dpp_pkex_bi = wpa_s->dpp_pb_bi;
	os_memcpy(wpa_s->dpp_pb_resp_hash, r_hash, SHA256_MAC_LEN);

	pkex = dpp_pkex_init(wpa_s, wpa_s->dpp_pkex_bi, wpa_s->own_addr,
			     "PBPKEX", (const char *) wpa_s->dpp_pb_c_nonce,
			     wpa_s->dpp_pb_bi->curve->nonce_len,
			     true);
	if (!pkex) {
		wpas_dpp_push_button_stop(wpa_s);
		return;
	}
	if (!dpp_session_adopt(wpa_s, &pkex->sess, &wpa_s->dpp_pb_sess, src))
		dpp_session_begin(wpa_s, &pkex->sess, DPP_METHOD_PUSH_BUTTON,
				  DPP_ROLE_CONFIGURATOR);
	dpp_session_note_peer(&pkex->sess, src);
	dpp_session_note_bootstrap_id_own(&pkex->sess, wpa_s->dpp_pkex_bi->id);
	dpp_session_progress(&pkex->sess, DPP_STAGE_PKEX_EXCHANGE);
	pkex->freq = freq;
	pkex->freq_offset = freq_offset;

	wpa_s->dpp_pkex = pkex;
	msg = wpa_s->dpp_pkex->exchange_req;
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_TX "dst=" MACSTR
		" freq=%u freq_offset=%u chan=%d type=%d type_str=%s",
		MAC2STR(src), freq, freq_offset,
		ieee80211_freq_to_display_chan(freq, freq_offset, wpa_s->conf->country),
		DPP_PA_PKEX_EXCHANGE_REQ,
		dpp_pa_frame_type_txt(DPP_PA_PKEX_EXCHANGE_REQ));
	wait_time = wpa_s->max_remain_on_chan;
	if (wait_time > 2000)
		wait_time = 2000;
	offchannel_send_action(wpa_s, pkex->freq, pkex->freq_offset, src,
			       wpa_s->own_addr, broadcast,
			       wpabuf_head(msg), wpabuf_len(msg),
			       wait_time, wpas_dpp_tx_pkex_status, 0);
	pkex->exch_req_wait_time = 2000;
	pkex->exch_req_tries = 1;

	/* Use the externally provided configuration */
	os_free(wpa_s->dpp_pkex_auth_cmd);
	len = 30 + os_strlen(wpa_s->dpp_pb_cmd);
	wpa_s->dpp_pkex_auth_cmd = os_malloc(len);
	if (wpa_s->dpp_pkex_auth_cmd)
		os_snprintf(wpa_s->dpp_pkex_auth_cmd, len, " own=%d %s",
			    wpa_s->dpp_pkex_bi->id, wpa_s->dpp_pb_cmd);
	else
		wpas_dpp_push_button_stop(wpa_s);
}


static void
wpas_dpp_rx_pb_presence_announcement(struct wpa_supplicant *wpa_s,
				     const u8 *src, const u8 *hdr,
				     const u8 *buf, size_t len,
				     unsigned int freq, unsigned int freq_offset)
{
	const u8 *r_hash;
	u16 r_hash_len;
	unsigned int i;
	bool found = false;
	struct dpp_pb_info *info, *tmp;
	struct os_reltime now, age;
	struct wpabuf *msg;

	os_get_reltime(&now);
	wpa_printf(MSG_DEBUG, "DPP: Push Button Presence Announcement from "
		   MACSTR, MAC2STR(src));

	r_hash = dpp_get_attr(buf, len, DPP_ATTR_R_BOOTSTRAP_KEY_HASH,
			      &r_hash_len);
	if (!r_hash || r_hash_len != SHA256_MAC_LEN) {
		wpa_printf(MSG_INFO,
			   "DPP: Missing or invalid required Responder Bootstrapping Key Hash attribute");
		return;
	}
	wpa_hexdump(MSG_MSGDUMP, "DPP: Responder Bootstrapping Key Hash",
		    r_hash, r_hash_len);

	for (i = 0; i < DPP_PB_INFO_COUNT; i++) {
		info = &wpa_s->dpp_pb[i];
		if ((info->rx_time.sec == 0 && info->rx_time.usec == 0) ||
		    os_memcmp(r_hash, info->hash, SHA256_MAC_LEN) != 0)
			continue;
		wpa_printf(MSG_DEBUG,
			   "DPP: Active push button Enrollee already known");
		found = true;
		info->rx_time = now;
	}

	if (!found) {
		for (i = 0; i < DPP_PB_INFO_COUNT; i++) {
			tmp = &wpa_s->dpp_pb[i];
			if (tmp->rx_time.sec == 0 && tmp->rx_time.usec == 0)
				continue;

			if (os_reltime_expired(&now, &tmp->rx_time, 120)) {
				wpa_hexdump(MSG_DEBUG,
					    "DPP: Push button Enrollee hash expired",
					    tmp->hash, SHA256_MAC_LEN);
				tmp->rx_time.sec = 0;
				tmp->rx_time.usec = 0;
				continue;
			}

			wpa_hexdump(MSG_DEBUG,
				    "DPP: Push button session overlap with hash",
				    tmp->hash, SHA256_MAC_LEN);
			if (wpas_dpp_pb_active(wpa_s))
				dpp_session_end(wpa_s, wpas_dpp_pb_sess(wpa_s),
						DPP_RESULT_PB_SESSION_OVERLAP);
			wpas_dpp_push_button_stop(wpa_s);
			return;
		}

		/* Replace the oldest entry */
		info = &wpa_s->dpp_pb[0];
		for (i = 1; i < DPP_PB_INFO_COUNT; i++) {
			tmp = &wpa_s->dpp_pb[i];
			if (os_reltime_before(&tmp->rx_time, &info->rx_time))
				info = tmp;
		}
		wpa_printf(MSG_DEBUG, "DPP: New active push button Enrollee");
		os_memcpy(info->hash, r_hash, SHA256_MAC_LEN);
		info->rx_time = now;
	}

	if (!wpas_dpp_pb_active(wpa_s)) {
		wpa_printf(MSG_DEBUG,
			   "DPP: Discard message since own push button has not been pressed");
		return;
	}

	if (wpa_s->dpp_pb_announce_time.sec == 0 &&
	    wpa_s->dpp_pb_announce_time.usec == 0) {
		/* Start a wait before allowing PKEX to be initiated */
		wpa_s->dpp_pb_announce_time = now;
	}

	if (!wpa_s->dpp_pb_bi) {
		int res;

		res = dpp_bootstrap_gen(wpa_s->dpp, "type=pkex");
		if (res < 0)
			return;
		wpa_s->dpp_pb_bi = dpp_bootstrap_get_id(wpa_s->dpp, res);
		if (!wpa_s->dpp_pb_bi)
			return;

		if (random_get_bytes(wpa_s->dpp_pb_c_nonce,
				     wpa_s->dpp_pb_bi->curve->nonce_len)) {
			wpa_printf(MSG_ERROR,
				   "DPP: Failed to generate C-nonce");
			wpas_dpp_push_button_stop(wpa_s);
			return;
		}
	}
	dpp_session_note_bootstrap_id_own(&wpa_s->dpp_pb_sess,
					  wpa_s->dpp_pb_bi->id);

	/* Skip the response if one was sent within last 50 ms since the
	 * Enrollee is going to send out at least three announcement messages.
	 */
	os_reltime_sub(&now, &wpa_s->dpp_pb_last_resp, &age);
	if (age.sec == 0 && age.usec < 50000) {
		wpa_printf(MSG_DEBUG,
			   "DPP: Skip Push Button Presence Announcement Response frame immediately after having sent one");
		return;
	}

	msg = dpp_build_pb_announcement_resp(
		wpa_s->dpp_pb_bi, r_hash, wpa_s->dpp_pb_c_nonce,
		wpa_s->dpp_pb_bi->curve->nonce_len);
	if (!msg) {
		wpas_dpp_push_button_stop(wpa_s);
		return;
	}

	wpa_printf(MSG_DEBUG,
		   "DPP: Send Push Button Presence Announcement Response to "
		   MACSTR, MAC2STR(src));
	wpa_s->dpp_pb_last_resp = now;

	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_TX "dst=" MACSTR
		" freq=%u freq_offset=%u chan=%d type=%d type_str=%s",
		MAC2STR(src), freq, freq_offset,
		ieee80211_freq_to_display_chan(freq, freq_offset, wpa_s->conf->country),
		DPP_PA_PB_PRESENCE_ANNOUNCEMENT_RESP,
		dpp_pa_frame_type_txt(DPP_PA_PB_PRESENCE_ANNOUNCEMENT_RESP));
	offchannel_send_action(wpa_s, freq, freq_offset, src, wpa_s->own_addr, broadcast,
			       wpabuf_head(msg), wpabuf_len(msg),
			       0, NULL, 0);
	wpabuf_free(msg);

	if (os_reltime_expired(&now, &wpa_s->dpp_pb_announce_time, 15))
		wpas_dpp_pb_pkex_init(wpa_s, freq, freq_offset, src, r_hash);
}


static void
wpas_dpp_rx_pb_presence_announcement_resp(struct wpa_supplicant *wpa_s,
					  const u8 *src, const u8 *hdr,
					  const u8 *buf, size_t len,
					  unsigned int freq,
					  unsigned int freq_offset)
{
	const u8 *i_hash, *r_hash, *c_nonce;
	u16 i_hash_len, r_hash_len, c_nonce_len;
	bool overlap = false;

	if (!wpa_s->dpp_pb_announcement || !wpa_s->dpp_pb_bi ||
	    wpa_s->dpp_pb_configurator) {
		wpa_printf(MSG_INFO,
			   "DPP: Not in active push button Enrollee mode - discard Push Button Presence Announcement Response from "
			   MACSTR, MAC2STR(src));
		return;
	}

	wpa_printf(MSG_DEBUG,
		   "DPP: Push Button Presence Announcement Response from "
		   MACSTR, MAC2STR(src));

	i_hash = dpp_get_attr(buf, len, DPP_ATTR_I_BOOTSTRAP_KEY_HASH,
			      &i_hash_len);
	r_hash = dpp_get_attr(buf, len, DPP_ATTR_R_BOOTSTRAP_KEY_HASH,
			      &r_hash_len);
	c_nonce = dpp_get_attr(buf, len, DPP_ATTR_CONFIGURATOR_NONCE,
			       &c_nonce_len);
	if (!i_hash || i_hash_len != SHA256_MAC_LEN ||
	    !r_hash || r_hash_len != SHA256_MAC_LEN ||
	    !c_nonce || c_nonce_len > DPP_MAX_NONCE_LEN) {
		wpa_printf(MSG_INFO,
			   "DPP: Missing or invalid required attribute");
		return;
	}
	wpa_hexdump(MSG_MSGDUMP, "DPP: Initiator Bootstrapping Key Hash",
		    i_hash, i_hash_len);
	wpa_hexdump(MSG_MSGDUMP, "DPP: Responder Bootstrapping Key Hash",
		    r_hash, r_hash_len);
	wpa_hexdump(MSG_MSGDUMP, "DPP: Configurator Nonce",
		    c_nonce, c_nonce_len);

#ifdef CONFIG_TESTING_OPTIONS
	if (dpp_test == DPP_TEST_INVALID_R_BOOTSTRAP_KEY_HASH_PB_REQ &&
	    os_memcmp(r_hash, wpa_s->dpp_pb_bi->pubkey_hash_chirp,
		      SHA256_MAC_LEN - 1) == 0)
		goto skip_hash_check;
#endif /* CONFIG_TESTING_OPTIONS */
	if (os_memcmp(r_hash, wpa_s->dpp_pb_bi->pubkey_hash_chirp,
		      SHA256_MAC_LEN) != 0) {
		wpa_printf(MSG_INFO,
			   "DPP: Unexpected push button Responder hash - abort");
		overlap = true;
	}
#ifdef CONFIG_TESTING_OPTIONS
skip_hash_check:
#endif /* CONFIG_TESTING_OPTIONS */

	if (wpa_s->dpp_pb_resp_freq &&
	    os_memcmp(i_hash, wpa_s->dpp_pb_init_hash, SHA256_MAC_LEN) != 0) {
		wpa_printf(MSG_INFO,
			   "DPP: Push button session overlap detected - abort");
		overlap = true;
	}

	if (overlap) {
		dpp_session_end(wpa_s, wpas_dpp_pb_sess(wpa_s),
				DPP_RESULT_PB_SESSION_OVERLAP);
		wpas_dpp_push_button_stop(wpa_s);
		return;
	}

	if (!wpa_s->dpp_pb_resp_freq) {
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_PB_STATUS
			"discovered push button AP/Configurator " MACSTR,
			MAC2STR(src));
		MORSE_DPP_EVT_CALL(MORSE_DPP_EVT_PB_DISCOVERY, pb_discovery,
				   .peer_mac = src);
		dpp_session_progress(&wpa_s->dpp_pb_sess,
				     DPP_STAGE_PB_PEER_FOUND);
		dpp_session_note_peer(&wpa_s->dpp_pb_sess, src);
		wpa_s->dpp_pb_resp_freq = freq;
		wpa_s->dpp_pb_resp_freq_offset = freq_offset;
		os_memcpy(wpa_s->dpp_pb_init_hash, i_hash, SHA256_MAC_LEN);
		os_memcpy(wpa_s->dpp_pb_c_nonce, c_nonce, c_nonce_len);
		wpa_s->dpp_pb_c_nonce_len = c_nonce_len;
	}
}


static void
wpas_dpp_tx_priv_intro_status(struct wpa_supplicant *wpa_s,
			      unsigned int freq, unsigned int freq_offset,
			      const u8 *dst,
			      const u8 *src, const u8 *bssid,
			      const u8 *data, size_t data_len,
			      enum offchannel_send_action_result result)
{
	const char *res_txt;

	res_txt = result == OFFCHANNEL_SEND_ACTION_SUCCESS ? "SUCCESS" :
		(result == OFFCHANNEL_SEND_ACTION_NO_ACK ? "no-ACK" :
		 "FAILED");
	wpa_printf(MSG_DEBUG, "DPP: TX status: freq=%u dst=" MACSTR
		   " result=%s (DPP Private Peer Introduction Update)",
		   freq, MAC2STR(dst), res_txt);
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_TX_STATUS "dst=" MACSTR
		" freq=%u chan=%d result=%s", MAC2STR(dst), freq,
		ieee80211_freq_to_display_chan(freq, 0, wpa_s->conf->country),
		res_txt);

	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_INTRO "peer=" MACSTR " version=%u",
		MAC2STR(src), wpa_s->dpp_intro_peer_version);

	wpa_printf(MSG_DEBUG,
		   "DPP: Try connection again after successful network introduction");
	if (wpa_supplicant_fast_associate(wpa_s) != 1) {
		wpa_supplicant_cancel_sched_scan(wpa_s);
		wpa_supplicant_req_scan(wpa_s, 0, 0);
	}
}


static int
wpas_dpp_send_private_peer_intro_update(struct wpa_supplicant *wpa_s,
					struct dpp_introduction *intro,
					struct wpa_ssid *ssid,
					const u8 *dst, unsigned int freq, unsigned int freq_offset)
{
	struct wpabuf *pt, *msg, *enc_ct;
	size_t len;
	u8 ver = DPP_VERSION;
	int conn_ver;
	const u8 *aad;
	size_t aad_len;
	unsigned int wait_time;

	wpa_printf(MSG_DEBUG, "HPKE(kem_id=%u kdf_id=%u aead_id=%u)",
		   intro->kem_id, intro->kdf_id, intro->aead_id);

	/* Plaintext for HPKE */
	len = 5 + 4 + os_strlen(ssid->dpp_connector);
	pt = wpabuf_alloc(len);
	if (!pt)
		return -1;

	/* Protocol Version */
	conn_ver = dpp_get_connector_version(ssid->dpp_connector);
	if (conn_ver > 0 && ver != conn_ver) {
		wpa_printf(MSG_INFO,
			   "DPP: Use Connector version %d instead of current protocol version %d",
			   conn_ver, ver);
		ver = conn_ver;
	}
	wpabuf_put_le16(pt, DPP_ATTR_PROTOCOL_VERSION);
	wpabuf_put_le16(pt, 1);
	wpabuf_put_u8(pt, ver);

	/* Connector */
	wpabuf_put_le16(pt, DPP_ATTR_CONNECTOR);
	wpabuf_put_le16(pt, os_strlen(ssid->dpp_connector));
	wpabuf_put_str(pt, ssid->dpp_connector);
	wpa_hexdump_buf(MSG_MSGDUMP, "DPP: Plaintext for HPKE", pt);

	/* HPKE(pt) using AP's public key (from its Connector) */
	msg = dpp_alloc_msg(DPP_PA_PRIV_PEER_INTRO_UPDATE, 0);
	if (!msg) {
		wpabuf_free(pt);
		return -1;
	}
	aad = wpabuf_head_u8(msg) + 2; /* from the OUI field (inclusive) */
	aad_len = DPP_HDR_LEN; /* to the DPP Frame Type field (inclusive) */
	wpa_hexdump(MSG_MSGDUMP, "DPP: AAD for HPKE", aad, aad_len);

	enc_ct = hpke_base_seal(intro->kem_id, intro->kdf_id, intro->aead_id,
				intro->peer_key, NULL, 0, aad, aad_len,
				wpabuf_head(pt), wpabuf_len(pt));
	wpabuf_free(pt);
	wpabuf_free(msg);
	if (!enc_ct) {
		wpa_printf(MSG_INFO, "DPP: HPKE Seal(Connector) failed");
		return -1;
	}
	wpa_hexdump_buf(MSG_MSGDUMP, "DPP: HPKE enc|ct", enc_ct);

	/* HPKE(pt) to generate payload for Wrapped Data */
	len = 5 + 4 + wpabuf_len(enc_ct);
	msg = dpp_alloc_msg(DPP_PA_PRIV_PEER_INTRO_UPDATE, len);
	if (!msg) {
		wpabuf_free(enc_ct);
		return -1;
	}

	/* Transaction ID */
	wpabuf_put_le16(msg, DPP_ATTR_TRANSACTION_ID);
	wpabuf_put_le16(msg, 1);
	wpabuf_put_u8(msg, TRANSACTION_ID);

	/* Wrapped Data */
	wpabuf_put_le16(msg, DPP_ATTR_WRAPPED_DATA);
	wpabuf_put_le16(msg, wpabuf_len(enc_ct));
	wpabuf_put_buf(msg, enc_ct);
	wpabuf_free(enc_ct);

	wpa_hexdump_buf(MSG_MSGDUMP, "DPP: Private Peer Intro Update", msg);

	/* TODO: Timeout on AP response */
	wait_time = wpa_s->max_remain_on_chan;
	if (wait_time > 2000)
		wait_time = 2000;
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_TX "dst=" MACSTR
		" freq=%u freq_offset=%u chan=%d type=%d type_str=%s",
		MAC2STR(dst), freq, freq_offset,
		ieee80211_freq_to_display_chan(freq, freq_offset, wpa_s->conf->country),
		DPP_PA_PRIV_PEER_INTRO_QUERY,
		dpp_pa_frame_type_txt(DPP_PA_PRIV_PEER_INTRO_QUERY));
	offchannel_send_action(wpa_s, freq, freq_offset, dst, wpa_s->own_addr, broadcast,
			       wpabuf_head(msg), wpabuf_len(msg),
			       wait_time, wpas_dpp_tx_priv_intro_status, 0);
	wpabuf_free(msg);

	return 0;
}


static void
wpas_dpp_rx_priv_peer_intro_notify(struct wpa_supplicant *wpa_s,
				   const u8 *src, const u8 *hdr,
				   const u8 *buf, size_t len,
				   unsigned int freq, unsigned int freq_offset)
{
	struct wpa_ssid *ssid;
	const u8 *connector, *trans_id, *version;
	u16 connector_len, trans_id_len, version_len;
	u8 peer_version = 1;
	struct dpp_introduction intro;
	struct rsn_pmksa_cache_entry *entry;
	struct os_time now;
	struct os_reltime rnow;
	os_time_t expiry;
	unsigned int seconds;
	enum dpp_status_error res;

	os_memset(&intro, 0, sizeof(intro));

	wpa_printf(MSG_DEBUG, "DPP: Private Peer Introduction Notify from "
		   MACSTR, MAC2STR(src));
	if (is_zero_ether_addr(wpa_s->dpp_intro_bssid) ||
	    !ether_addr_equal(src, wpa_s->dpp_intro_bssid)) {
		wpa_printf(MSG_INFO, "DPP: Not waiting for response from "
			   MACSTR " - drop", MAC2STR(src));
		return;
	}
	offchannel_send_action_done(wpa_s);

	for (ssid = wpa_s->conf->ssid; ssid; ssid = ssid->next) {
		if (ssid == wpa_s->dpp_intro_network)
			break;
	}
	if (!ssid || !ssid->dpp_connector || !ssid->dpp_netaccesskey ||
	    !ssid->dpp_csign) {
		wpa_printf(MSG_INFO,
			   "DPP: Profile not found for network introduction");
		return;
	}

	trans_id = dpp_get_attr(buf, len, DPP_ATTR_TRANSACTION_ID,
			       &trans_id_len);
	if (!trans_id || trans_id_len != 1) {
		wpa_printf(MSG_INFO,
			   "DPP: Peer did not include Transaction ID");
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_INTRO "peer=" MACSTR
			" fail=missing_transaction_id", MAC2STR(src));
		goto fail;
	}
	if (trans_id[0] != TRANSACTION_ID) {
		wpa_printf(MSG_INFO,
			   "DPP: Ignore frame with unexpected Transaction ID %u",
			   trans_id[0]);
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_INTRO "peer=" MACSTR
			" fail=transaction_id_mismatch", MAC2STR(src));
		goto fail;
	}

	connector = dpp_get_attr(buf, len, DPP_ATTR_CONNECTOR, &connector_len);
	if (!connector) {
		wpa_printf(MSG_INFO,
			   "DPP: Peer did not include its Connector");
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_INTRO "peer=" MACSTR
			" fail=missing_connector", MAC2STR(src));
		goto fail;
	}

	version = dpp_get_attr(buf, len, DPP_ATTR_PROTOCOL_VERSION,
			       &version_len);
	if (!version || version_len < 1) {
		wpa_printf(MSG_INFO,
			   "DPP: Peer did not include valid Version");
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_INTRO "peer=" MACSTR
			" fail=missing_version", MAC2STR(src));
		goto fail;
	}

	res = dpp_peer_intro(&intro, ssid->dpp_connector,
			     ssid->dpp_netaccesskey,
			     ssid->dpp_netaccesskey_len,
			     ssid->dpp_csign,
			     ssid->dpp_csign_len,
			     connector, connector_len, &expiry, NULL);
	if (res != DPP_STATUS_OK) {
		wpa_printf(MSG_INFO,
			   "DPP: Network Introduction protocol resulted in failure");
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_INTRO "peer=" MACSTR
			" fail=peer_connector_validation_failed", MAC2STR(src));
		wpas_dpp_send_conn_status_result(wpa_s, res);
		goto fail;
	}

	peer_version = version[0];
	if (intro.peer_version && intro.peer_version >= 2 &&
	    peer_version != intro.peer_version) {
		wpa_printf(MSG_INFO,
			   "DPP: Protocol version mismatch (Connector: %d Attribute: %d",
			   intro.peer_version, peer_version);
		wpas_dpp_send_conn_status_result(wpa_s, DPP_STATUS_NO_MATCH);
		goto fail;
	}
	wpa_s->dpp_intro_peer_version = peer_version;

	entry = os_zalloc(sizeof(*entry));
	if (!entry)
		goto fail;
	entry->dpp_pfs = peer_version >= 2;
	os_memcpy(entry->aa, src, ETH_ALEN);
	os_memcpy(entry->spa, wpa_s->own_addr, ETH_ALEN);
	os_memcpy(entry->pmkid, intro.pmkid, PMKID_LEN);
	os_memcpy(entry->pmk, intro.pmk, intro.pmk_len);
	entry->pmk_len = intro.pmk_len;
	entry->akmp = WPA_KEY_MGMT_DPP;
	if (expiry) {
		os_get_time(&now);
		seconds = expiry - now.sec;
	} else {
		seconds = 86400 * 7;
	}

	if (wpas_dpp_send_private_peer_intro_update(wpa_s, &intro, ssid, src,
						    freq, freq_offset) < 0) {
		os_free(entry);
		goto fail;
	}

	os_get_reltime(&rnow);
	entry->expiration = rnow.sec + seconds;
	entry->reauth_time = rnow.sec + seconds;
	entry->network_ctx = ssid;
	wpa_sm_pmksa_cache_add_entry(wpa_s->wpa, entry);

	/* Association will be initiated from TX status handler for the Private
	 * Peer Intro Update: wpas_dpp_tx_priv_intro_status() */

fail:
	dpp_peer_intro_deinit(&intro);
}

#endif /* CONFIG_DPP3 */


#ifdef CONFIG_TESTING_OPTIONS

/*
 * DPP fault injection. Use this to inject late or missing TX status for a
 * dpp frame.
 *
 * SET dpp_test_tx_noack <type>
 *	Report the TX status of DPP frames of <type> as no-ACK.
 * SET dpp_test_tx_status_delay <type>:<delay_ms>
 *	Deliver the TX status of DPP frames of <type> <delay_ms> late.
 *
 * <type> is enum dpp_public_action_frame_type; -1 disables the fault.
 * Invalid frame type is rejected. FLUSH clears all of them.
 * When delay_ms is not given, default to 0.
 */

int wpas_dpp_test_set_fault(const char *value, u32 *types,
			    unsigned int *delay_ms)
{
	const char *pos;
	char *end;
	long type, delay;

	type = strtol(value, &end, 10);
	if (end == value || (*end && *end != ':')) {
		wpa_printf(MSG_ERROR, "%s: Failed parsing DPP frame type", __func__);
		return -1;
	}

	if (type == -1) {
		*types = 0;
		wpa_printf(MSG_DEBUG, "%s: Disabling the given fault injection", __func__);
		return 0;
	}

	if (!dpp_is_valid_type(type)) {
		wpa_printf(MSG_ERROR, "%s: Invalid DPP frame type given", __func__);
		return -1;
	}

	*types = BIT(type);
	if (!delay_ms)
		return 0;

	pos = *end == ':' ? end + 1 : NULL;
	if (!pos) {
		*delay_ms = 0;
	} else {
		delay = strtol(pos, &end, 10);
		if (end == pos || *end || delay < 0) {
			wpa_printf(MSG_ERROR,
				"%s: Failed to parse time or time given can't be negative",
				__func__);
			return -1;
		}
		*delay_ms = delay;
	}

	return 0;
}


static void wpas_dpp_test_tx_status_cb(void *eloop_ctx, void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;
	struct wpabuf *frame = wpa_s->dpp_test_tx_status_frame;

	if (!frame)
		return;
	wpa_s->dpp_test_tx_status_frame = NULL;

	wpa_printf(MSG_INFO,
		   "TESTING: Deliver delayed TX status of DPP frame type %u",
		   wpabuf_head_u8(frame)[24 + 7]);
	wpa_s->dpp_test_tx_status_redelivering = true;
	offchannel_send_action_tx_status(wpa_s, wpa_s->dpp_test_tx_status_dst,
					 wpabuf_head(frame), wpabuf_len(frame),
					 wpa_s->dpp_test_tx_status_result);
	wpa_s->dpp_test_tx_status_redelivering = false;
	wpabuf_free(frame);
}


/**
 * wpas_dpp_test_tx_status - Apply TX status faults to an Action frame
 * @wpa_s: Pointer to wpa_supplicant data
 * @dst: Destination of the frame
 * @data: The transmitted frame, starting from the IEEE 802.11 header
 * @data_len: Length of @data
 * @result: TX status result; may be overridden
 * Returns: 1 if the TX status was deferred and must not be processed now
 *
 * A deferred status is re-delivered through offchannel_send_action_tx_status(),
 * so a newer frame sent in the meantime replaces the pending one exactly as it
 * would with a slow driver.
 */
int wpas_dpp_test_tx_status(struct wpa_supplicant *wpa_s, const u8 *dst,
			    const u8 *data, size_t data_len,
			    enum offchannel_send_action_result *result)
{
	const u8 *pos = data + 24;
	unsigned int ms = wpa_s->dpp_test_tx_status_delay_ms;
	u8 dpp_type;
	int action_category;
	int action_code;
	const u8 *action_oui;
	u8 oui_dpp_id;

	/* Early exit when no fault is set */
	if (!wpa_s->dpp_test_tx_status_delay && !wpa_s->dpp_test_tx_noack)
		return 0;

	/* Size need to be at least 802.11 header frame + DPP Public Action Header */
	if (data_len < 24 + 8)
		return 0;

	action_category = pos[0];
	action_code = pos[1];
	action_oui = &pos[2];
	oui_dpp_id = pos[5];
	/* Check that it is a DPP frame */
	if (action_category != WLAN_ACTION_PUBLIC ||
	    action_code != WLAN_PA_VENDOR_SPECIFIC ||
	    WPA_GET_BE24(action_oui) != OUI_WFA || oui_dpp_id != DPP_OUI_TYPE)
		return 0;

	dpp_type = pos[7];
	if (!dpp_is_valid_type(dpp_type))
		return 0;

	if ((wpa_s->dpp_test_tx_status_delay & BIT(dpp_type)) &&
	    !wpa_s->dpp_test_tx_status_redelivering) {
		if (wpa_s->dpp_test_tx_status_frame) {
			wpa_printf(MSG_INFO,
				   "TESTING: Delayed TX status already pending - do not delay DPP frame type %u",
				   dpp_type);
		} else {
			wpa_s->dpp_test_tx_status_frame =
				wpabuf_alloc_copy(data, data_len);
			if (wpa_s->dpp_test_tx_status_frame) {
				os_memcpy(wpa_s->dpp_test_tx_status_dst, dst,
					  ETH_ALEN);
				wpa_s->dpp_test_tx_status_result = *result;
				wpa_printf(MSG_INFO,
					   "TESTING: Delay TX status of DPP frame type %u by %u ms",
					   dpp_type, ms);
				eloop_register_timeout(
					ms / 1000, (ms % 1000) * 1000,
					wpas_dpp_test_tx_status_cb, wpa_s,
					NULL);
				return 1;
			}
		}
	}

	if ((wpa_s->dpp_test_tx_noack & BIT(dpp_type)) &&
	    *result == OFFCHANNEL_SEND_ACTION_SUCCESS) {
		wpa_printf(MSG_INFO,
			   "TESTING: Report TX status of DPP frame type %u as no-ACK",
			   dpp_type);
		*result = OFFCHANNEL_SEND_ACTION_NO_ACK;
	}

	return 0;
}


static void wpas_dpp_test_faults_deinit(struct wpa_supplicant *wpa_s)
{
	eloop_cancel_timeout(wpas_dpp_test_tx_status_cb, wpa_s, NULL);
	wpabuf_free(wpa_s->dpp_test_tx_status_frame);
	wpa_s->dpp_test_tx_status_frame = NULL;
	wpa_s->dpp_test_tx_noack = 0;
	wpa_s->dpp_test_tx_status_delay = 0;
	wpa_s->dpp_test_tx_status_delay_ms = 0;
}

#endif /* CONFIG_TESTING_OPTIONS */


void wpas_dpp_rx_action(struct wpa_supplicant *wpa_s, const u8 *src,
			const u8 *buf, size_t len, unsigned int freq,
			unsigned int freq_offset, int ssi_signal)
{
	u8 crypto_suite;
	enum dpp_public_action_frame_type type;
	const u8 *hdr;
	unsigned int pkex_t;

	if (len < DPP_HDR_LEN)
		return;
	if (WPA_GET_BE24(buf) != OUI_WFA || buf[3] != DPP_OUI_TYPE)
		return;
	hdr = buf;
	buf += 4;
	len -= 4;
	crypto_suite = *buf++;
	type = *buf++;
	len -= 2;

	wpa_printf(MSG_DEBUG,
		   "DPP: Received DPP Public Action frame crypto suite %u type %d from "
		   MACSTR " freq=%u rssi=%d",
		   crypto_suite, type, MAC2STR(src), freq, ssi_signal);
#ifdef CONFIG_TESTING_OPTIONS
	if (wpa_s->dpp_discard_public_action &&
	    type != DPP_PA_PEER_DISCOVERY_RESP &&
	    type != DPP_PA_PRIV_PEER_INTRO_NOTIFY) {
		wpa_printf(MSG_DEBUG,
			   "TESTING: Discard received DPP Public Action frame");
		return;
	}
#endif /* CONFIG_TESTING_OPTIONS */
	if (crypto_suite != 1) {
		wpa_printf(MSG_INFO, "DPP: Unsupported crypto suite %u",
			   crypto_suite);
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_RX "src=" MACSTR
			" freq=%u freq_offset=%d chan=%d type=%d type_str=%s ignore=unsupported-crypto-suite rssi=%d",
			MAC2STR(src), freq, freq_offset,
			ieee80211_freq_to_display_chan(freq, freq_offset,
						       wpa_s->conf->country),
			type, dpp_pa_frame_type_txt(type), ssi_signal);
		return;
	}
	wpa_hexdump(MSG_MSGDUMP, "DPP: Received message attributes", buf, len);
	if (dpp_check_attrs(buf, len) < 0) {
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_RX "src=" MACSTR
			" freq=%u freq_offset=%d chan=%d type=%d type_str=%s ignore=invalid-attributes rssi=%d",
			MAC2STR(src), freq, freq_offset,
			ieee80211_freq_to_display_chan(freq, freq_offset,
						       wpa_s->conf->country),
			type, dpp_pa_frame_type_txt(type), ssi_signal);
		return;
	}
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_RX "src=" MACSTR
		" freq=%u freq_offset=%d chan=%d type=%d type_str=%s rssi=%d",
		MAC2STR(src), freq, freq_offset,
		ieee80211_freq_to_display_chan(freq, freq_offset, wpa_s->conf->country),
		type, dpp_pa_frame_type_txt(type), ssi_signal);

	dpp_session_note_frame_rx(wpas_dpp_frame_sess(wpa_s, src, type), type,
				  wpas_dpp_sess_freq_khz(freq, freq_offset),
				  ssi_signal, wpa_s->conf->country);

	switch (type) {
	case DPP_PA_AUTHENTICATION_REQ:
		wpas_dpp_rx_auth_req(wpa_s, src, hdr, buf, len, freq, freq_offset);
		break;
	case DPP_PA_AUTHENTICATION_RESP:
		wpas_dpp_rx_auth_resp(wpa_s, src, hdr, buf, len, freq, freq_offset);
		break;
	case DPP_PA_AUTHENTICATION_CONF:
		wpas_dpp_rx_auth_conf(wpa_s, src, hdr, buf, len);
		break;
	case DPP_PA_PEER_DISCOVERY_RESP:
		wpas_dpp_rx_peer_disc_resp(wpa_s, src, buf, len);
		break;
#ifdef CONFIG_DPP3
	case DPP_PA_PKEX_EXCHANGE_REQ:
		/* This is for PKEXv2, but for now, process only with
		 * CONFIG_DPP3 to avoid issues with a capability that has not
		 * been tested with other implementations. */
		wpas_dpp_rx_pkex_exchange_req(wpa_s, src, buf, len, freq,
					      freq_offset, true);
		break;
#endif /* CONFIG_DPP3 */
	case DPP_PA_PKEX_V1_EXCHANGE_REQ:
		wpas_dpp_rx_pkex_exchange_req(wpa_s, src, buf, len, freq,
					      freq_offset, false);
		break;
	case DPP_PA_PKEX_EXCHANGE_RESP:
		wpas_dpp_rx_pkex_exchange_resp(wpa_s, src, buf, len, freq,
					       freq_offset);
		break;
	case DPP_PA_PKEX_COMMIT_REVEAL_REQ:
		wpas_dpp_rx_pkex_commit_reveal_req(wpa_s, src, hdr, buf, len,
						   freq, freq_offset);
		break;
	case DPP_PA_PKEX_COMMIT_REVEAL_RESP:
		wpas_dpp_rx_pkex_commit_reveal_resp(wpa_s, src, hdr, buf, len,
						    freq, freq_offset);
		break;
#ifdef CONFIG_DPP2
	case DPP_PA_CONFIGURATION_RESULT:
		wpas_dpp_rx_conf_result(wpa_s, src, hdr, buf, len);
		break;
	case DPP_PA_CONNECTION_STATUS_RESULT:
		wpas_dpp_rx_conn_status_result(wpa_s, src, hdr, buf, len);
		break;
	case DPP_PA_PRESENCE_ANNOUNCEMENT:
		wpas_dpp_rx_presence_announcement(wpa_s, src, hdr, buf, len,
						  freq, freq_offset);
		break;
	case DPP_PA_RECONFIG_ANNOUNCEMENT:
		wpas_dpp_rx_reconfig_announcement(wpa_s, src, hdr, buf, len,
						  freq, freq_offset);
		break;
	case DPP_PA_RECONFIG_AUTH_REQ:
		wpas_dpp_rx_reconfig_auth_req(wpa_s, src, hdr, buf, len, freq, freq_offset);
		break;
	case DPP_PA_RECONFIG_AUTH_RESP:
		wpas_dpp_rx_reconfig_auth_resp(wpa_s, src, hdr, buf, len, freq, freq_offset);
		break;
	case DPP_PA_RECONFIG_AUTH_CONF:
		wpas_dpp_rx_reconfig_auth_conf(wpa_s, src, hdr, buf, len, freq, freq_offset);
		break;
#endif /* CONFIG_DPP2 */
#ifdef CONFIG_DPP3
	case DPP_PA_PB_PRESENCE_ANNOUNCEMENT:
		wpas_dpp_rx_pb_presence_announcement(wpa_s, src, hdr,
						     buf, len, freq, freq_offset);
		break;
	case DPP_PA_PB_PRESENCE_ANNOUNCEMENT_RESP:
		wpas_dpp_rx_pb_presence_announcement_resp(wpa_s, src, hdr,
							  buf, len, freq, freq_offset);
		break;
#ifndef MM_IOT_DPP_DISABLE_PRIVATE_PEER_INTRO
	case DPP_PA_PRIV_PEER_INTRO_NOTIFY:
		wpas_dpp_rx_priv_peer_intro_notify(wpa_s, src, hdr,
						   buf, len, freq, freq_offset);
		break;
#endif /* MM_IOT_DPP_DISABLE_PRIVATE_PEER_INTRO */
#endif /* CONFIG_DPP3 */
	default:
		wpa_printf(MSG_INFO,
			   "DPP: Ignored unsupported frame subtype %d", type);
		break;
	}

	if (wpa_s->dpp_pkex)
		pkex_t = wpa_s->dpp_pkex->t;
	else if (wpa_s->dpp_pkex_bi)
		pkex_t = wpa_s->dpp_pkex_bi->pkex_t;
	else
		pkex_t = 0;
	if (pkex_t >= PKEX_COUNTER_T_LIMIT) {
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_PKEX_T_LIMIT "id=0");
		wpas_dpp_pkex_remove(wpa_s, "*");
	}
}


static void wpas_dpp_gas_initial_resp_timeout(void *eloop_ctx,
					      void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;
	struct dpp_authentication *auth = wpa_s->dpp_auth;

	if (!auth || !auth->waiting_config || !auth->config_resp_ctx)
		return;

	wpa_printf(MSG_DEBUG,
		   "DPP: No configuration available from upper layers - send initial response with comeback delay");
	gas_server_set_comeback_delay(wpa_s->gas_server, auth->config_resp_ctx,
				      500);
}


static struct wpabuf *
wpas_dpp_gas_req_handler(void *ctx, void *resp_ctx, const u8 *sa,
			 const u8 *query, size_t query_len, int *comeback_delay)
{
	struct wpa_supplicant *wpa_s = ctx;
	struct dpp_authentication *auth = wpa_s->dpp_auth;
	struct wpabuf *resp;

	wpa_printf(MSG_DEBUG, "DPP: GAS request from " MACSTR,
		   MAC2STR(sa));
	if (!auth || (!auth->auth_success && !auth->reconfig_success) ||
	    !ether_addr_equal(sa, auth->peer_mac_addr)) {
		wpa_printf(MSG_INFO, "DPP: No matching exchange in progress");
		return NULL;
	}

	if (wpa_s->dpp_auth_ok_on_ack && auth->configurator) {
		wpa_printf(MSG_INFO,
			   "DPP: Have not received ACK for Auth Confirm yet - assume it was received based on this GAS request");
		/* wpas_dpp_auth_success() would normally have been called from
		 * TX status handler, but since there was no such handler call
		 * yet, simply send out the event message and proceed with
		 * exchange. */
		dpp_notify_auth_success(auth, 1);
		wpa_s->dpp_auth_ok_on_ack = 0;
#ifdef CONFIG_TESTING_OPTIONS
		if (dpp_test == DPP_TEST_STOP_AT_AUTH_CONF) {
			wpa_printf(MSG_INFO,
				   "DPP: TESTING - stop at Authentication Confirm");
			return NULL;
		}
#endif /* CONFIG_TESTING_OPTIONS */
	}

	wpa_hexdump(MSG_DEBUG,
		    "DPP: Received Configuration Request (GAS Query Request)",
		    query, query_len);
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_CONF_REQ_RX "src=" MACSTR,
		MAC2STR(sa));
	resp = dpp_conf_req_rx(auth, query, query_len);

	auth->gas_server_ctx = resp_ctx;

#ifdef CONFIG_DPP2
	if (!resp && auth->waiting_cert) {
		wpa_printf(MSG_DEBUG, "DPP: Certificate not yet ready");
		auth->config_resp_ctx = resp_ctx;
		*comeback_delay = 500;
		return NULL;
	}
#endif /* CONFIG_DPP2 */

	if (!resp && auth->waiting_config &&
	    (auth->peer_bi || auth->tmp_peer_bi)) {
		char *buf = NULL, *name = "";
		char band[200], *pos, *end;
		int i, res, *opclass = auth->e_band_support;
		char *mud_url = "N/A";

		wpa_printf(MSG_DEBUG, "DPP: Configuration not yet ready");
		auth->config_resp_ctx = resp_ctx;
		*comeback_delay = -1;
		if (auth->e_name) {
			size_t len = os_strlen(auth->e_name);

			buf = os_malloc(len * 4 + 1);
			if (buf) {
				printf_encode(buf, len * 4 + 1,
					      (const u8 *) auth->e_name, len);
				name = buf;
			}
		}
		band[0] = '\0';
		pos = band;
		end = band + sizeof(band);
		for (i = 0; opclass && opclass[i]; i++) {
			res = os_snprintf(pos, end - pos, "%s%d",
					  pos == band ? "" : ",", opclass[i]);
			if (os_snprintf_error(end - pos, res)) {
				*pos = '\0';
				break;
			}
			pos += res;
		}
		if (auth->e_mud_url) {
			size_t len = os_strlen(auth->e_mud_url);

			if (!has_ctrl_char((const u8 *) auth->e_mud_url, len))
				mud_url = auth->e_mud_url;
		}
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_CONF_NEEDED "peer=%d src="
			MACSTR " net_role=%s name=\"%s\" opclass=%s mud_url=%s",
			auth->peer_bi ? auth->peer_bi->id :
			auth->tmp_peer_bi->id, MAC2STR(sa),
			dpp_netrole_str(auth->e_netrole), name, band, mud_url);
		os_free(buf);

		eloop_cancel_timeout(wpas_dpp_gas_initial_resp_timeout, wpa_s,
				     NULL);
		eloop_register_timeout(0, 50000,
				       wpas_dpp_gas_initial_resp_timeout, wpa_s,
				       NULL);
		return NULL;
	}

	auth->conf_resp = resp;
	if (!resp) {
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_CONF_FAILED);
		dpp_session_end(wpa_s, &auth->sess,
				DPP_RESULT_CONF_NO_MATCHING_CONFIG);
		dpp_auth_deinit(wpa_s->dpp_auth);
		wpa_s->dpp_auth = NULL;
	}
	return resp;
}


static void
wpas_dpp_gas_status_handler(void *ctx, struct wpabuf *resp, int ok)
{
	struct wpa_supplicant *wpa_s = ctx;
	struct dpp_authentication *auth = wpa_s->dpp_auth;

	if (!auth) {
		wpabuf_free(resp);
		return;
	}
	if (auth->conf_resp != resp) {
		wpa_printf(MSG_INFO,
			   "DPP: Ignore GAS status report (ok=%d) for unknown response",
			ok);
		wpabuf_free(resp);
		return;
	}

#ifdef CONFIG_DPP2
	if (auth->waiting_csr && ok) {
		wpa_printf(MSG_DEBUG, "DPP: Waiting for CSR");
		wpabuf_free(resp);
		return;
	}
#endif /* CONFIG_DPP2 */

#ifdef CONFIG_DPP3
	if (auth->waiting_new_key && ok) {
		wpa_printf(MSG_DEBUG, "DPP: Waiting for a new key");
		wpabuf_free(resp);
		return;
	}
#endif /* CONFIG_DPP3 */

	wpa_printf(MSG_DEBUG, "DPP: Configuration exchange completed (ok=%d)",
		   ok);
	eloop_cancel_timeout(wpas_dpp_reply_wait_timeout, wpa_s, NULL);
	eloop_cancel_timeout(wpas_dpp_auth_conf_wait_timeout, wpa_s, NULL);
	eloop_cancel_timeout(wpas_dpp_auth_resp_retry_timeout, wpa_s, NULL);
#ifdef CONFIG_DPP2
	if (ok && auth->peer_version >= 2 &&
	    auth->conf_resp_status == DPP_STATUS_OK &&
	    !auth->waiting_conf_result) {
		wpa_printf(MSG_DEBUG, "DPP: Wait for Configuration Result");
		auth->waiting_conf_result = 1;
		auth->conf_resp = NULL;
		wpabuf_free(resp);
		eloop_cancel_timeout(wpas_dpp_config_result_wait_timeout,
				     wpa_s, NULL);
		eloop_register_timeout(2, 0,
				       wpas_dpp_config_result_wait_timeout,
				       wpa_s, NULL);
		return;
	}
#endif /* CONFIG_DPP2 */
	offchannel_send_action_done(wpa_s);
	wpas_dpp_listen_stop(wpa_s);
	if (ok) {
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_CONF_SENT "conf_status=%d",
			auth->conf_resp_status);
		dpp_session_end(wpa_s, &auth->sess, DPP_RESULT_SUCCESS);
	} else {
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_CONF_FAILED);
		dpp_session_end(wpa_s, &auth->sess,
				DPP_RESULT_CONF_SEND_FAILED);
	}

	dpp_auth_deinit(wpa_s->dpp_auth);
	wpa_s->dpp_auth = NULL;
	wpabuf_free(resp);
#ifdef CONFIG_DPP3
	if (wpas_dpp_pb_active(wpa_s)) {
		if (ok)
			wpas_dpp_remove_pb_hash(wpa_s);
		wpas_dpp_push_button_stop(wpa_s);
	}
#endif /* CONFIG_DPP3 */
}


int wpas_dpp_configurator_sign(struct wpa_supplicant *wpa_s, const char *cmd)
{
	struct dpp_authentication *auth;
	int ret = -1;
	char *curve = NULL;

	auth = dpp_alloc_auth(wpa_s->dpp, wpa_s);
	if (!auth)
		return -1;

	curve = get_param(cmd, " curve=");
	wpas_dpp_set_testing_options(wpa_s, auth);
	if (dpp_set_configurator(auth, cmd) == 0 &&
	    dpp_configurator_own_config(auth, curve, 0) == 0)
		ret = wpas_dpp_handle_config_obj(wpa_s, auth,
						 &auth->conf_obj[0]);
	if (!ret)
		wpas_dpp_post_process_config(wpa_s, auth);

	dpp_auth_deinit(auth);
	os_free(curve);

	return ret;
}


static void
wpas_dpp_tx_introduction_status(struct wpa_supplicant *wpa_s,
				unsigned int freq, unsigned int freq_offset,
				const u8 *dst,
				const u8 *src, const u8 *bssid,
				const u8 *data, size_t data_len,
				enum offchannel_send_action_result result)
{
	const char *res_txt;

	res_txt = result == OFFCHANNEL_SEND_ACTION_SUCCESS ? "SUCCESS" :
		(result == OFFCHANNEL_SEND_ACTION_NO_ACK ? "no-ACK" :
		 "FAILED");
	wpa_printf(MSG_DEBUG, "DPP: TX status: freq=%u freq_offset=%u"
		   " dst=" MACSTR " result=%s (DPP Peer Discovery Request)",
		   freq, freq_offset, MAC2STR(dst), res_txt);
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_TX_STATUS "dst=" MACSTR
		" freq=%u freq_offset=%u chan=%d result=%s",
		MAC2STR(dst), freq, freq_offset,
		ieee80211_freq_to_display_chan(freq, freq_offset, wpa_s->conf->country),
		res_txt);
	/* TODO: Time out wait for response more quickly in error cases? */
}


#ifdef CONFIG_DPP3
static int wpas_dpp_start_private_peer_intro(struct wpa_supplicant *wpa_s,
					     struct wpa_ssid *ssid,
					     struct wpa_bss *bss)
{
	struct wpabuf *msg;
	unsigned int wait_time;
	size_t len;
	u8 ver = DPP_VERSION;
	int conn_ver;

	len = 5 + 5;
	msg = dpp_alloc_msg(DPP_PA_PRIV_PEER_INTRO_QUERY, len);
	if (!msg)
		return -1;

	/* Transaction ID */
	wpabuf_put_le16(msg, DPP_ATTR_TRANSACTION_ID);
	wpabuf_put_le16(msg, 1);
	wpabuf_put_u8(msg, TRANSACTION_ID);

	conn_ver = dpp_get_connector_version(ssid->dpp_connector);
	if (conn_ver > 0 && ver != conn_ver) {
		wpa_printf(MSG_INFO,
			   "DPP: Use Connector version %d instead of current protocol version %d",
			   conn_ver, ver);
		ver = conn_ver;
	}

	/* Protocol Version */
	wpabuf_put_le16(msg, DPP_ATTR_PROTOCOL_VERSION);
	wpabuf_put_le16(msg, 1);
	wpabuf_put_u8(msg, ver);

	wpa_hexdump_buf(MSG_MSGDUMP, "DPP: Private Peer Intro Query", msg);

	/* TODO: Timeout on AP response */
	wait_time = wpa_s->max_remain_on_chan;
	if (wait_time > 2000)
		wait_time = 2000;
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_TX "dst=" MACSTR
		" freq=%u freq_offset=%u chan=%d type=%d type_str=%s",
		MAC2STR(bss->bssid), bss->freq, bss->freq_offset,
		ieee80211_freq_to_display_chan(bss->freq, bss->freq_offset,
					       wpa_s->conf->country),
		DPP_PA_PRIV_PEER_INTRO_QUERY,
		dpp_pa_frame_type_txt(DPP_PA_PRIV_PEER_INTRO_QUERY));
	offchannel_send_action(wpa_s, bss->freq, bss->freq_offset,
			       bss->bssid, wpa_s->own_addr,
			       broadcast,
			       wpabuf_head(msg), wpabuf_len(msg),
			       wait_time, wpas_dpp_tx_introduction_status, 0);
	wpabuf_free(msg);

	/* Request this connection attempt to terminate - new one will be
	 * started when network introduction protocol completes */
	os_memcpy(wpa_s->dpp_intro_bssid, bss->bssid, ETH_ALEN);
	wpa_s->dpp_intro_network = ssid;
	return 1;
}
#endif /* CONFIG_DPP3 */


int wpas_dpp_check_connect(struct wpa_supplicant *wpa_s, struct wpa_ssid *ssid,
			   struct wpa_bss *bss)
{
	struct os_time now;
	struct wpabuf *msg;
	unsigned int wait_time;
	const u8 *rsn;
	struct wpa_ie_data ied;
	size_t len;

	if (!(ssid->key_mgmt & WPA_KEY_MGMT_DPP) || !bss)
		return 0; /* Not using DPP AKM - continue */
	rsn = wpa_bss_get_rsne(wpa_s, bss, ssid, false);
	if (rsn && wpa_parse_wpa_ie(rsn, 2 + rsn[1], &ied) == 0 &&
	    !(ied.key_mgmt & WPA_KEY_MGMT_DPP))
		return 0; /* AP does not support DPP AKM - continue */
	if (wpa_sm_pmksa_exists(wpa_s->wpa, bss->bssid, wpa_s->own_addr, ssid))
		return 0; /* PMKSA exists for DPP AKM - continue */

	if (!ssid->dpp_connector || !ssid->dpp_netaccesskey ||
	    !ssid->dpp_csign) {
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_MISSING_CONNECTOR
			"missing %s",
			!ssid->dpp_connector ? "Connector" :
			(!ssid->dpp_netaccesskey ? "netAccessKey" :
			 "C-sign-key"));
		return -1;
	}

	os_get_time(&now);

	if (ssid->dpp_netaccesskey_expiry &&
	    (os_time_t) ssid->dpp_netaccesskey_expiry < now.sec) {
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_MISSING_CONNECTOR
			"netAccessKey expired");
		return -1;
	}

	wpa_printf(MSG_DEBUG,
		   "DPP: Starting %snetwork introduction protocol to derive PMKSA for "
		   MACSTR,
		   ssid->dpp_connector_privacy ? "private " : "",
		   MAC2STR(bss->bssid));
	if (wpa_s->wpa_state == WPA_SCANNING)
		wpa_supplicant_set_state(wpa_s, wpa_s->scan_prev_wpa_state);

#ifdef CONFIG_DPP3
	if (ssid->dpp_connector_privacy)
		return wpas_dpp_start_private_peer_intro(wpa_s, ssid, bss);
#endif /* CONFIG_DPP3 */

	len = 5 + 4 + os_strlen(ssid->dpp_connector);
#ifdef CONFIG_DPP2
	len += 5;
#endif /* CONFIG_DPP2 */
	msg = dpp_alloc_msg(DPP_PA_PEER_DISCOVERY_REQ, len);
	if (!msg)
		return -1;

#ifdef CONFIG_TESTING_OPTIONS
	if (dpp_test == DPP_TEST_NO_TRANSACTION_ID_PEER_DISC_REQ) {
		wpa_printf(MSG_INFO, "DPP: TESTING - no Transaction ID");
		goto skip_trans_id;
	}
	if (dpp_test == DPP_TEST_INVALID_TRANSACTION_ID_PEER_DISC_REQ) {
		wpa_printf(MSG_INFO, "DPP: TESTING - invalid Transaction ID");
		wpabuf_put_le16(msg, DPP_ATTR_TRANSACTION_ID);
		wpabuf_put_le16(msg, 0);
		goto skip_trans_id;
	}
#endif /* CONFIG_TESTING_OPTIONS */

	/* Transaction ID */
	wpabuf_put_le16(msg, DPP_ATTR_TRANSACTION_ID);
	wpabuf_put_le16(msg, 1);
	wpabuf_put_u8(msg, TRANSACTION_ID);

#ifdef CONFIG_TESTING_OPTIONS
skip_trans_id:
	if (dpp_test == DPP_TEST_NO_CONNECTOR_PEER_DISC_REQ) {
		wpa_printf(MSG_INFO, "DPP: TESTING - no Connector");
		goto skip_connector;
	}
	if (dpp_test == DPP_TEST_INVALID_CONNECTOR_PEER_DISC_REQ) {
		char *connector;

		wpa_printf(MSG_INFO, "DPP: TESTING - invalid Connector");
		connector = dpp_corrupt_connector_signature(
			ssid->dpp_connector);
		if (!connector) {
			wpabuf_free(msg);
			return -1;
		}
		wpabuf_put_le16(msg, DPP_ATTR_CONNECTOR);
		wpabuf_put_le16(msg, os_strlen(connector));
		wpabuf_put_str(msg, connector);
		os_free(connector);
		goto skip_connector;
	}
#endif /* CONFIG_TESTING_OPTIONS */

	/* DPP Connector */
	wpabuf_put_le16(msg, DPP_ATTR_CONNECTOR);
	wpabuf_put_le16(msg, os_strlen(ssid->dpp_connector));
	wpabuf_put_str(msg, ssid->dpp_connector);

#ifdef CONFIG_TESTING_OPTIONS
skip_connector:
	if (dpp_test == DPP_TEST_NO_PROTOCOL_VERSION_PEER_DISC_REQ) {
		wpa_printf(MSG_INFO, "DPP: TESTING - no Protocol Version");
		goto skip_proto_ver;
	}
#endif /* CONFIG_TESTING_OPTIONS */

#ifdef CONFIG_DPP2
	if (DPP_VERSION > 1) {
		u8 ver = DPP_VERSION;
#ifdef CONFIG_DPP3
		int conn_ver;

		conn_ver = dpp_get_connector_version(ssid->dpp_connector);
		if (conn_ver > 0 && ver != conn_ver) {
			wpa_printf(MSG_INFO,
				   "DPP: Use Connector version %d instead of current protocol version %d",
				   conn_ver, ver);
			ver = conn_ver;
		}
#endif /* CONFIG_DPP3 */

#ifdef CONFIG_TESTING_OPTIONS
	if (dpp_test == DPP_TEST_INVALID_PROTOCOL_VERSION_PEER_DISC_REQ) {
		wpa_printf(MSG_INFO, "DPP: TESTING - invalid Protocol Version");
		ver = 1;
	}
#endif /* CONFIG_TESTING_OPTIONS */

		/* Protocol Version */
		wpabuf_put_le16(msg, DPP_ATTR_PROTOCOL_VERSION);
		wpabuf_put_le16(msg, 1);
		wpabuf_put_u8(msg, ver);
	}
#endif /* CONFIG_DPP2 */

#ifdef CONFIG_TESTING_OPTIONS
skip_proto_ver:
#endif /* CONFIG_TESTING_OPTIONS */

	/* TODO: Timeout on AP response */
	wait_time = wpa_s->max_remain_on_chan;
	if (wait_time > 2000)
		wait_time = 2000;
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_TX "dst=" MACSTR
		" freq=%u freq_offset=%u chan=%d type=%d type_str=%s",
		MAC2STR(bss->bssid), bss->freq, bss->freq_offset,
		ieee80211_freq_to_display_chan(bss->freq, bss->freq_offset,
					       wpa_s->conf->country),
		DPP_PA_PEER_DISCOVERY_REQ,
		dpp_pa_frame_type_txt(DPP_PA_PEER_DISCOVERY_REQ));
	offchannel_send_action(wpa_s, bss->freq, bss->freq_offset,
			       bss->bssid, wpa_s->own_addr,
			       broadcast,
			       wpabuf_head(msg), wpabuf_len(msg),
			       wait_time, wpas_dpp_tx_introduction_status, 0);
	wpabuf_free(msg);

	/* Request this connection attempt to terminate - new one will be
	 * started when network introduction protocol completes */
	os_memcpy(wpa_s->dpp_intro_bssid, bss->bssid, ETH_ALEN);
	wpa_s->dpp_intro_network = ssid;
	return 1;
}


int wpas_dpp_pkex_add(struct wpa_supplicant *wpa_s, const char *cmd)
{
	struct dpp_bootstrap_info *own_bi;
	const char *pos, *end;
#ifdef CONFIG_DPP3
	enum dpp_pkex_ver ver = PKEX_VER_AUTO;
#else /* CONFIG_DPP3 */
	enum dpp_pkex_ver ver = PKEX_VER_ONLY_1;
#endif /* CONFIG_DPP3 */
	int tcp_port = DPP_TCP_PORT;
	struct hostapd_ip_addr *ipaddr = NULL;
#if defined(CONFIG_DPP2) && !defined(MM_IOT_DPP_DISABLE_TCP)
	struct hostapd_ip_addr ipaddr_buf;
	char *addr;

	pos = os_strstr(cmd, " tcp_port=");
	if (pos) {
		pos += 10;
		tcp_port = atoi(pos);
	}

	addr = get_param(cmd, " tcp_addr=");
	if (addr) {
		int res;

		res = hostapd_parse_ip_addr(addr, &ipaddr_buf);
		os_free(addr);
		if (res)
			return -1;
		ipaddr = &ipaddr_buf;
	}
#endif /* CONFIG_DPP2 */

	pos = os_strstr(cmd, " own=");
	if (!pos)
		return -1;
	pos += 5;
	own_bi = dpp_bootstrap_get_id(wpa_s->dpp, atoi(pos));
	if (!own_bi) {
		wpa_printf(MSG_INFO,
			   "DPP: Identified bootstrap info not found");
		return -1;
	}
	if (own_bi->type != DPP_BOOTSTRAP_PKEX) {
		wpa_printf(MSG_INFO,
			   "DPP: Identified bootstrap info not for PKEX");
		return -1;
	}
	wpa_s->dpp_pkex_bi = own_bi;
	own_bi->pkex_t = 0; /* clear pending errors on new code */

	os_free(wpa_s->dpp_pkex_identifier);
	wpa_s->dpp_pkex_identifier = NULL;
	pos = os_strstr(cmd, " identifier=");
	if (pos) {
		pos += 12;
		end = os_strchr(pos, ' ');
		if (!end)
			return -1;
		wpa_s->dpp_pkex_identifier = os_malloc(end - pos + 1);
		if (!wpa_s->dpp_pkex_identifier)
			return -1;
		os_memcpy(wpa_s->dpp_pkex_identifier, pos, end - pos);
		wpa_s->dpp_pkex_identifier[end - pos] = '\0';
	}

	pos = os_strstr(cmd, " code=");
	if (!pos)
		return -1;
	os_free(wpa_s->dpp_pkex_code);
	wpa_s->dpp_pkex_code = os_strdup(pos + 6);
	if (!wpa_s->dpp_pkex_code)
		return -1;
	wpa_s->dpp_pkex_code_len = os_strlen(wpa_s->dpp_pkex_code);

	pos = os_strstr(cmd, " ver=");
	if (pos) {
		int v;

		pos += 5;
		v = atoi(pos);
		if (v == 1)
			ver = PKEX_VER_ONLY_1;
		else if (v == 2)
			ver = PKEX_VER_ONLY_2;
		else
			return -1;
	}
	wpa_s->dpp_pkex_ver = ver;

	if (os_strstr(cmd, " init=1")) {
		if (wpas_dpp_pkex_init(wpa_s, ver, ipaddr, tcp_port) < 0)
			return -1;
	} else {
#ifdef CONFIG_DPP2
		dpp_controller_pkex_add(wpa_s->dpp, own_bi,
					wpa_s->dpp_pkex_code,
					wpa_s->dpp_pkex_identifier);
#endif /* CONFIG_DPP2 */
	}

	/* TODO: Support multiple PKEX info entries */

	os_free(wpa_s->dpp_pkex_auth_cmd);
	wpa_s->dpp_pkex_auth_cmd = os_strdup(cmd);

	return 1;
}


int wpas_dpp_pkex_remove(struct wpa_supplicant *wpa_s, const char *id)
{
	unsigned int id_val;

	if (os_strcmp(id, "*") == 0) {
		id_val = 0;
	} else {
		id_val = atoi(id);
		if (id_val == 0)
			return -1;
	}

	if ((id_val != 0 && id_val != 1))
		return -1;

	/* TODO: Support multiple PKEX entries */
	os_free(wpa_s->dpp_pkex_code);
	wpa_s->dpp_pkex_code = NULL;
	os_free(wpa_s->dpp_pkex_identifier);
	wpa_s->dpp_pkex_identifier = NULL;
	os_free(wpa_s->dpp_pkex_auth_cmd);
	wpa_s->dpp_pkex_auth_cmd = NULL;
	wpa_s->dpp_pkex_bi = NULL;
	/* TODO: Remove dpp_pkex only if it is for the identified PKEX code */
	if (wpa_s->dpp_pkex)
		dpp_session_end(wpa_s, &wpa_s->dpp_pkex->sess,
				DPP_RESULT_PKEX_CODE_REMOVED);
	dpp_pkex_free(wpa_s->dpp_pkex);
	wpa_s->dpp_pkex = NULL;
	return 0;
}


void wpas_dpp_stop(struct wpa_supplicant *wpa_s)
{
	if (wpa_s->dpp_auth || wpa_s->dpp_pkex || wpa_s->dpp_pkex_wait_auth_req)
		offchannel_send_action_done(wpa_s);
	if (wpa_s->dpp_auth)
		dpp_session_end(wpa_s, &wpa_s->dpp_auth->sess,
				DPP_RESULT_ABORTED);
	if (wpa_s->dpp_pkex)
		dpp_session_end(wpa_s, &wpa_s->dpp_pkex->sess,
				DPP_RESULT_ABORTED);
	dpp_session_end(wpa_s, &wpa_s->dpp_handover_sess, DPP_RESULT_ABORTED);
	dpp_auth_deinit(wpa_s->dpp_auth);
	wpa_s->dpp_auth = NULL;
	dpp_pkex_free(wpa_s->dpp_pkex);
	wpa_s->dpp_pkex = NULL;
	wpa_s->dpp_pkex_wait_auth_req = false;
	if (wpa_s->gas && wpa_s->dpp_gas_client && wpa_s->dpp_gas_dialog_token >= 0)
		gas_query_stop(wpa_s->gas, wpa_s->dpp_gas_dialog_token);
#ifdef CONFIG_DPP3
	wpas_dpp_push_button_stop(wpa_s);
#endif /* CONFIG_DPP3 */
}


static void wpas_dpp_chirp_forever_cb(void *eloop_ctx, void *timeout_ctx);
static void wpas_dpp_chirp_forever_watchdog_cb(void *eloop_ctx,
					       void *timeout_ctx);
static void wpas_dpp_chirp_forever_start_after(struct wpa_supplicant *wpa_s,
	unsigned int secs);

#if defined(CONFIG_DPP2) && !defined(MM_IOT_DPP_DISABLE_CONFIG_KEY)
static void wpas_dpp_set_key(struct wpa_supplicant *wpa_s, EC_KEY *eckey)
{
	unsigned char *der = NULL;
	int der_len = i2d_ECPrivateKey(eckey, &der);
	int i;
	char *key = NULL;
	char *cmd = NULL;
	int size;

	if (!der || der_len <= 0)
		return;

	key = malloc((der_len * 2) + 1);
	if (!key)
		goto exit;

	for (i = 0; i < der_len; i++)
		sprintf((char *)(key + i * 2), "%02X", der[i]);
	key[i * 2] = '\0';

	size = os_snprintf(NULL, 0, "type=qrcode mac="MACSTR" key=%s",
		MAC2STR(wpa_s->own_addr), key);

	cmd = malloc(size + 1);
	if (!cmd)
		goto exit;

	os_snprintf(cmd, size+1, "type=qrcode mac="MACSTR" key=%s",
		MAC2STR(wpa_s->own_addr), key);
	dpp_bootstrap_gen(wpa_s->dpp, cmd);

exit:
	OPENSSL_free(der);
	free(key);
	free(cmd);
}
#endif /* CONFIG_DPP2 && !MM_IOT_DPP_DISABLE_CONFIG_KEY */

int wpas_dpp_init(struct wpa_supplicant *wpa_s)
{
	struct dpp_global_config config;
	u8 adv_proto_id[7];

	adv_proto_id[0] = WLAN_EID_VENDOR_SPECIFIC;
	adv_proto_id[1] = 5;
	WPA_PUT_BE24(&adv_proto_id[2], OUI_WFA);
	adv_proto_id[5] = DPP_OUI_TYPE;
	adv_proto_id[6] = 0x01;

	if (gas_server_register(wpa_s->gas_server, adv_proto_id,
				sizeof(adv_proto_id), wpas_dpp_gas_req_handler,
				wpas_dpp_gas_status_handler, wpa_s) < 0)
		return -1;

	os_memset(&config, 0, sizeof(config));
	config.cb_ctx = wpa_s;
#ifdef CONFIG_DPP2
	config.remove_bi = wpas_dpp_remove_bi;
#endif /* CONFIG_DPP2 */
	wpa_s->dpp = dpp_global_init(&config);
#if defined(CONFIG_DPP2) && !defined(MM_IOT_DPP_DISABLE_CONFIG_KEY)
	if (wpa_s->conf->dpp_key && wpa_s->dpp) {
		BIO *bio;
		EC_KEY *eckey;
		EVP_PKEY *pkey;

		bio = BIO_new_file(wpa_s->conf->dpp_key, "r");
		if (!bio)
			return -1;

		pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
		BIO_free(bio);

		eckey = EVP_PKEY_get1_EC_KEY(pkey);
		EVP_PKEY_free(pkey);
		if (!eckey)
			return -1;

		wpas_dpp_set_key(wpa_s, eckey);

		EC_KEY_free(eckey);
	}
	wpas_dpp_chirp_forever_start_after(wpa_s,
		DEFAULT_CHIRP_FOREVER_START_DELAY_S);
#endif /* CONFIG_DPP2 && !MM_IOT_DPP_DISABLE_CONFIG_KEY */
	return wpa_s->dpp ? 0 : -1;
}


void wpas_dpp_deinit(struct wpa_supplicant *wpa_s)
{
#ifdef CONFIG_TESTING_OPTIONS
	os_free(wpa_s->dpp_config_obj_override);
	wpa_s->dpp_config_obj_override = NULL;
	os_free(wpa_s->dpp_discovery_override);
	wpa_s->dpp_discovery_override = NULL;
	os_free(wpa_s->dpp_groups_override);
	wpa_s->dpp_groups_override = NULL;
	wpa_s->dpp_ignore_netaccesskey_mismatch = 0;
	wpas_dpp_test_faults_deinit(wpa_s);
#endif /* CONFIG_TESTING_OPTIONS */
	if (!wpa_s->dpp)
		return;
	eloop_cancel_timeout(wpas_dpp_pkex_retry_timeout, wpa_s, NULL);
	eloop_cancel_timeout(wpas_dpp_reply_wait_timeout, wpa_s, NULL);
	eloop_cancel_timeout(wpas_dpp_auth_conf_wait_timeout, wpa_s, NULL);
	eloop_cancel_timeout(wpas_dpp_init_timeout, wpa_s, NULL);
	eloop_cancel_timeout(wpas_dpp_auth_resp_retry_timeout, wpa_s, NULL);
	eloop_cancel_timeout(wpas_dpp_gas_initial_resp_timeout, wpa_s, NULL);
	eloop_cancel_timeout(wpas_dpp_gas_client_timeout, wpa_s, NULL);
	eloop_cancel_timeout(wpas_dpp_drv_wait_timeout, wpa_s, NULL);
	eloop_cancel_timeout(wpas_dpp_tx_auth_resp_roc_timeout, wpa_s, NULL);
	eloop_cancel_timeout(wpas_dpp_neg_freq_timeout, wpa_s, NULL);
	eloop_cancel_timeout(wpas_dpp_resume_connection, wpa_s, NULL);
#ifdef CONFIG_DPP2
	eloop_cancel_timeout(wpas_dpp_chirp_forever_cb, wpa_s, NULL);
	eloop_cancel_timeout(wpas_dpp_chirp_forever_watchdog_cb, wpa_s, NULL);
	eloop_cancel_timeout(wpas_dpp_config_result_wait_timeout, wpa_s, NULL);
	eloop_cancel_timeout(wpas_dpp_conn_status_result_wait_timeout,
			     wpa_s, NULL);
	eloop_cancel_timeout(wpas_dpp_conn_status_result_timeout, wpa_s, NULL);
	eloop_cancel_timeout(wpas_dpp_reconfig_reply_wait_timeout,
			     wpa_s, NULL);
	eloop_cancel_timeout(wpas_dpp_build_csr, wpa_s, NULL);
	eloop_cancel_timeout(wpas_dpp_connected_timeout, wpa_s, NULL);
	dpp_pfs_free(wpa_s->dpp_pfs);
	wpa_s->dpp_pfs = NULL;
	wpas_dpp_chirp_stop(wpa_s);
	dpp_free_reconfig_id(wpa_s->dpp_reconfig_id);
	wpa_s->dpp_reconfig_id = NULL;
#endif /* CONFIG_DPP2 */
#ifdef CONFIG_DPP3
	eloop_cancel_timeout(wpas_dpp_build_new_key, wpa_s, NULL);
#endif /* CONFIG_DPP3 */
	offchannel_send_action_done(wpa_s);
	wpas_dpp_listen_stop(wpa_s);
	dpp_session_end(wpa_s, &wpa_s->dpp_pb_sess, DPP_RESULT_IFACE_DEINIT);
	dpp_session_end_if_engaged(wpa_s, &wpa_s->dpp_chirp_sess,
				   DPP_RESULT_IFACE_DEINIT);
	wpas_dpp_stop(wpa_s);
	wpas_dpp_pkex_remove(wpa_s, "*");
	os_memset(wpa_s->dpp_intro_bssid, 0, ETH_ALEN);
	os_free(wpa_s->dpp_configurator_params);
	wpa_s->dpp_configurator_params = NULL;
	dpp_global_clear(wpa_s->dpp);
}


static int wpas_dpp_build_conf_resp(struct wpa_supplicant *wpa_s,
				    struct dpp_authentication *auth, bool tcp)
{
	struct wpabuf *resp;

	resp = dpp_build_conf_resp(auth, auth->e_nonce, auth->curve->nonce_len,
				   auth->e_netrole, true);
	if (!resp)
		return -1;

	if (tcp) {
		auth->conf_resp_tcp = resp;
		return 0;
	}

	eloop_cancel_timeout(wpas_dpp_gas_initial_resp_timeout, wpa_s, NULL);
	if (gas_server_set_resp(wpa_s->gas_server, auth->config_resp_ctx,
				resp) < 0) {
		wpa_printf(MSG_INFO,
			   "DPP: Could not find pending GAS response");
		wpabuf_free(resp);
		return -1;
	}
	auth->conf_resp = resp;
	return 0;
}


int wpas_dpp_conf_set(struct wpa_supplicant *wpa_s, const char *cmd)
{
	int peer;
	const char *pos;
	struct dpp_authentication *auth = wpa_s->dpp_auth;
	bool tcp = false;

	pos = os_strstr(cmd, " peer=");
	if (!pos)
		return -1;
	peer = atoi(pos + 6);
#ifdef CONFIG_DPP2
	if (!auth || !auth->waiting_config ||
	    (auth->peer_bi &&
	     (unsigned int) peer != auth->peer_bi->id)) {
		auth = dpp_controller_get_auth(wpa_s->dpp, peer);
		tcp = true;
	}
#endif /* CONFIG_DPP2 */

	if (!auth || !auth->waiting_config) {
		wpa_printf(MSG_INFO,
			   "DPP: No authentication exchange waiting for configuration information");
		return -1;
	}

	if ((!auth->peer_bi ||
	     (unsigned int) peer != auth->peer_bi->id) &&
	    (!auth->tmp_peer_bi ||
	     (unsigned int) peer != auth->tmp_peer_bi->id)) {
		wpa_printf(MSG_INFO, "DPP: Peer mismatch");
		return -1;
	}

	pos = os_strstr(cmd, " comeback=");
	if (pos) {
		eloop_cancel_timeout(wpas_dpp_gas_initial_resp_timeout, wpa_s,
				     NULL);
		gas_server_set_comeback_delay(wpa_s->gas_server,
					      auth->config_resp_ctx,
					      atoi(pos + 10));
		return 0;
	}

	if (dpp_set_configurator(auth, cmd) < 0)
		return -1;

	auth->use_config_query = false;
	auth->waiting_config = false;
	return wpas_dpp_build_conf_resp(wpa_s, auth, tcp);
}


#ifdef CONFIG_DPP2

int wpas_dpp_controller_start(struct wpa_supplicant *wpa_s, const char *cmd)
{
	struct dpp_controller_config config;
	const char *pos;

	os_memset(&config, 0, sizeof(config));
	config.allowed_roles = DPP_CAPAB_ENROLLEE | DPP_CAPAB_CONFIGURATOR;
	config.netrole = DPP_NETROLE_STA;
	config.msg_ctx = wpa_s;
	config.cb_ctx = wpa_s;
	config.process_conf_obj = wpas_dpp_process_conf_obj;
	config.tcp_msg_sent = wpas_dpp_tcp_msg_sent;
	if (cmd) {
		pos = os_strstr(cmd, " tcp_port=");
		if (pos) {
			pos += 10;
			config.tcp_port = atoi(pos);
		}

		pos = os_strstr(cmd, " role=");
		if (pos) {
			pos += 6;
			if (os_strncmp(pos, "configurator", 12) == 0)
				config.allowed_roles = DPP_CAPAB_CONFIGURATOR;
			else if (os_strncmp(pos, "enrollee", 8) == 0)
				config.allowed_roles = DPP_CAPAB_ENROLLEE;
			else if (os_strncmp(pos, "either", 6) == 0)
				config.allowed_roles = DPP_CAPAB_CONFIGURATOR |
					DPP_CAPAB_ENROLLEE;
			else
				return -1;
		}

		config.qr_mutual = os_strstr(cmd, " qr=mutual") != NULL;
	}
	config.configurator_params = wpa_s->dpp_configurator_params;
	return dpp_controller_start(wpa_s->dpp, &config);
}


static void wpas_dpp_chirp_next(void *eloop_ctx, void *timeout_ctx);

static void wpas_dpp_chirp_abort(struct wpa_supplicant *wpa_s,
				 const char *reason)
{
	wpa_printf(MSG_DEBUG, "DPP: %s", reason);
	offchannel_send_action_done(wpa_s);
	wpas_dpp_chirp_next(wpa_s, NULL);
}


static void wpas_dpp_chirp_timeout(void *eloop_ctx, void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;

	wpas_dpp_chirp_abort(wpa_s, "No chirp response received");
}


static void wpas_dpp_chirp_tx_status_timeout(void *eloop_ctx, void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;

	if (wpa_s->roc_waiting_drv_freq &&
	    wpa_s->roc_waiting_drv_freq == wpa_s->pending_action_freq) {
		/* The chirp has not been handed to the driver yet (e.g., the
		 * radio is still busy with a scan), so no TX status can have
		 * been generated - keep waiting rather than cancelling a
		 * frame that was never transmitted.
		 */
		wpa_printf(MSG_DEBUG,
			   "DPP: Chirp waiting for the driver to reach %u MHz",
			   wpa_s->roc_waiting_drv_freq);
		eloop_register_timeout(CHIRP_TX_STATUS_TIMEOUT_S, 0,
				       wpas_dpp_chirp_tx_status_timeout,
				       wpa_s, NULL);
		return;
	}

	wpas_dpp_chirp_abort(wpa_s, "No TX status received for chirp");
}


static void wpas_dpp_chirp_tx_status(struct wpa_supplicant *wpa_s,
				     unsigned int freq, unsigned int freq_offset,
				     const u8 *dst,
				     const u8 *src, const u8 *bssid,
				     const u8 *data, size_t data_len,
				     enum offchannel_send_action_result result)
{
	eloop_cancel_timeout(wpas_dpp_chirp_tx_status_timeout, wpa_s, NULL);

	dpp_session_note_tx(&wpa_s->dpp_chirp_sess, dst,
			     wpas_dpp_sess_freq_khz(freq, freq_offset),
			     wpas_dpp_tx_status_to_session(result),
			     wpa_s->conf->country);

	if (result == OFFCHANNEL_SEND_ACTION_FAILED) {
		wpa_printf(MSG_INFO, "DPP: Failed to send chirp on %d.%03d MHz",
			   freq, freq_offset);
		if (eloop_register_timeout(0, 0, wpas_dpp_chirp_next,
					   wpa_s, NULL) < 0)
			wpas_dpp_chirp_stop(wpa_s);
		return;
	}

	wpa_printf(MSG_DEBUG, "DPP: Chirp send completed - wait for response");
	if (eloop_register_timeout(2, 0, wpas_dpp_chirp_timeout,
				   wpa_s, NULL) < 0)
		wpas_dpp_chirp_stop(wpa_s);
}


static void wpas_dpp_chirp_start(struct wpa_supplicant *wpa_s)
{
	struct wpabuf *msg, *announce = NULL;
	int type;
	int freq;
	int freq_offset;

	msg = wpa_s->dpp_presence_announcement;
	type = DPP_PA_PRESENCE_ANNOUNCEMENT;
	if (!msg) {
		struct wpa_ssid *ssid = wpa_s->dpp_reconfig_ssid;

		if (ssid && wpa_s->dpp_reconfig_id &&
		    wpa_config_get_network(wpa_s->conf,
					   wpa_s->dpp_reconfig_ssid_id) ==
		    ssid) {
			announce = dpp_build_reconfig_announcement(
				ssid->dpp_csign,
				ssid->dpp_csign_len,
				ssid->dpp_netaccesskey,
				ssid->dpp_netaccesskey_len,
				wpa_s->dpp_reconfig_id);
			msg = announce;
		}
		if (!msg)
			return;
		type = DPP_PA_RECONFIG_ANNOUNCEMENT;
	}
	freq = wpa_s->dpp_chirp_freq_khz / 1000;
	freq_offset = wpa_s->dpp_chirp_freq_khz % 1000;
	wpa_printf(MSG_DEBUG, "DPP: Chirp on %d.%03d MHz", freq, freq_offset);
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_TX "dst=" MACSTR " freq=%d"
		" freq_offset=%d chan=%d type=%d type_str=%s",
		MAC2STR(broadcast), freq, freq_offset,
		ieee80211_freq_to_display_chan(freq, freq_offset, wpa_s->conf->country),
		type, dpp_pa_frame_type_txt(type));
	if (offchannel_send_action(
		    wpa_s, freq, freq_offset, broadcast,
		    wpa_s->own_addr, broadcast,
		    wpabuf_head(msg), wpabuf_len(msg),
		    2000, wpas_dpp_chirp_tx_status, 0) < 0 ||
	    eloop_register_timeout(CHIRP_TX_STATUS_TIMEOUT_S, 0,
				   wpas_dpp_chirp_tx_status_timeout,
				   wpa_s, NULL) < 0)
		wpas_dpp_chirp_stop(wpa_s);

	wpabuf_free(announce);
}

static void log_dpp_presence_ann_channels(struct wpa_supplicant *wpa_s, int *freqs_khz)
{
	int i;
	int n_freqs;

	if (!freqs_khz)
		return;

	n_freqs = int_array_len(freqs_khz);
	wpa_printf(MSG_INFO, "DPP: Announcing presence on %d channels", n_freqs);
	for (i = 0; i < n_freqs; i++) {
		int freq = freqs_khz[i] / 1000;
#ifdef CONFIG_MORSE_5GHZ_MAPPED
		char *country = wpa_s->conf ? wpa_s->conf->country : NULL;
		int chan_s1g = morse_ht_freq_to_s1g_chan(freq, country);
		int op_bw_s1g = morse_s1g_chan_to_bw(chan_s1g);

		wpa_printf(MSG_INFO, "DPP:    [%d] %d MHz (S1G operating: %d MHz)", chan_s1g,
			   freq, op_bw_s1g);
#else
		int freq_offset = freqs_khz[i] % 1000;

		wpa_printf(MSG_DEBUG, "DPP:    %d.%03d MHz", freq, freq_offset);
#endif
	}
}

static int * wpas_dpp_presence_ann_channels(struct wpa_supplicant *wpa_s,
					    struct dpp_bootstrap_info *bi)
{
	unsigned int i;
	struct hostapd_hw_modes *mode;
	int c;
	bool chan6 = wpa_s->hw.modes == NULL;
	int *freqs_khz = NULL;

	/* Channels from own bootstrapping info */
	if (bi) {
		for (i = 0; i < bi->num_freq; i++)
			int_array_add_unique(&freqs_khz, bi->freq[i]);
	}

	/* Preferred chirping channels */
	mode = get_mode(wpa_s->hw.modes, wpa_s->hw.num_modes,
			HOSTAPD_MODE_IEEE80211G, false);
	if (mode) {
		for (c = 0; c < mode->num_channels; c++) {
			struct hostapd_channel_data *chan = &mode->channels[c];

			if ((chan->flag & HOSTAPD_CHAN_DISABLED) ||
			    chan->freq != 2437)
				continue;
			chan6 = true;
			break;
		}
	}
	if (chan6)
		int_array_add_unique(&freqs_khz, 2437000);

	mode = get_mode(wpa_s->hw.modes, wpa_s->hw.num_modes,
			HOSTAPD_MODE_IEEE80211A, false);
	if (mode) {
#if defined(CONFIG_MORSE_5GHZ_MAPPED)
		int preferred_s1g_ht_freq = wpas_s1g_preferred_ht_announce_freq(wpa_s);
		int add_s1g_chan = 0;
#else
		int chan44 = 0, chan149 = 0;
#endif
		for (c = 0; c < mode->num_channels; c++) {
			struct hostapd_channel_data *chan = &mode->channels[c];

			if (chan->flag & (HOSTAPD_CHAN_DISABLED |
					  HOSTAPD_CHAN_RADAR))
				continue;
#if defined(CONFIG_MORSE_5GHZ_MAPPED)
			if (chan->freq == preferred_s1g_ht_freq)
				add_s1g_chan = 1;
#else
			if (chan->freq == 5220)
				chan44 = 1;
			if (chan->freq == 5745)
				chan149 = 1;
#endif
		}
#if defined(CONFIG_MORSE_5GHZ_MAPPED)
		if (add_s1g_chan)
			int_array_add_unique(&freqs_khz, preferred_s1g_ht_freq * 1000);
#else
		if (chan149)
			int_array_add_unique(&freqs_khz, 5745000);
		else if (chan44)
			int_array_add_unique(&freqs_khz, 5220000);
#endif
	}

	mode = get_mode(wpa_s->hw.modes, wpa_s->hw.num_modes,
			HOSTAPD_MODE_IEEE80211AD, false);
	if (mode) {
		for (c = 0; c < mode->num_channels; c++) {
			struct hostapd_channel_data *chan = &mode->channels[c];

			if ((chan->flag & (HOSTAPD_CHAN_DISABLED |
					   HOSTAPD_CHAN_RADAR)) ||
			    chan->freq != 60480)
				continue;
			int_array_add_unique(&freqs_khz, 60480000);
			break;
		}
	}

	return freqs_khz;
}

#ifdef CONFIG_MORSE_5GHZ_MAPPED
/* Get full S1G primary channel width of a BSS (if known) */
static int wpas_dpp_override_5g_s1g_frequency(const struct wpa_bss *bss, int freq_khz)
{
	int ret;
	const u8 *ie = wpa_bss_get_ie(bss, WLAN_EID_S1G_OPERATION);

	if (!ie)
		goto exit;

	if (ie[1] < (u8) sizeof(struct ieee80211_s1g_operation))
		goto exit;

	ret = morse_s1g_oper_ie_get_prim_ht_freq((const struct ieee80211_s1g_operation *) (ie + 2));
	if (ret <= 0)
		goto exit;

	freq_khz = ret * 1000;
exit:
	return freq_khz;
}
#endif

static void wpas_dpp_presence_ann_append_scan_results(struct wpa_supplicant *wpa_s, int **freqs_khz)
{
	struct wpa_bss *bss;
#if defined(CONFIG_MORSE_5GHZ_MAPPED)
	char *country = wpa_s->conf ? wpa_s->conf->country : NULL;
	int prim_on_preferred = 0;
	int prim_contains_preferred = 0;
	int preferred_s1g_ht_freq_khz;

	preferred_s1g_ht_freq_khz = wpas_s1g_preferred_ht_announce_freq(wpa_s);
	if (preferred_s1g_ht_freq_khz > 0)
		preferred_s1g_ht_freq_khz *= 1000;
#endif

	/* Add channels from scan results for APs that advertise Configurator
	 * Connectivity element */
	dl_list_for_each(bss, &wpa_s->bss, struct wpa_bss, list) {
		if (wpa_bss_get_vendor_ie(bss, DPP_CC_IE_VENDOR_TYPE)) {
			int freq_khz = bss->freq * 1000 + bss->freq_offset;

#ifdef CONFIG_MORSE_5GHZ_MAPPED
			/* Scan results are always reported on the 1MHz primary index channel,
			 * even if the full width of the primary channel is 2MHz. Override
			 * to the full width primary channel.
			 */
			int override_khz = wpas_dpp_override_5g_s1g_frequency(bss, freq_khz);

			if (morse_ht_freq_to_s1g_chan(override_khz / 1000, country) < 0)
				continue;

			if (preferred_s1g_ht_freq_khz > 0 &&
			    preferred_s1g_ht_freq_khz == freq_khz)
				prim_contains_preferred++;

			if (preferred_s1g_ht_freq_khz > 0 &&
			    preferred_s1g_ht_freq_khz == override_khz)
				prim_on_preferred++;

			freq_khz = override_khz;
#endif
			int_array_add_unique(freqs_khz, freq_khz);
		}
	}

#ifdef CONFIG_MORSE_5GHZ_MAPPED
	/* As per "6.2.2 Generation of Channel List for Presence Announcement -
	 * Wi-Fi Easy Connect Specification v2.0.0.6.", duplicate channels should
	 * be removed from the list (step 4).
	 *
	 * The preferred S1G channel may appear as the 1MHz subchannel of a BSSes
	 * 2MHz primary channel. When this happens, and the channel
	 * is not equal to the full primary channel of another BSS, the
	 * preferred channel should be removed from the list. This is to avoid
	 * duplicate annoucement sessions for a given BSS.
	 */
	if (!prim_on_preferred && prim_contains_preferred)
		int_array_del(freqs_khz, preferred_s1g_ht_freq_khz);
#endif
}

static void wpas_dpp_chirp_scan_res_handler(struct wpa_supplicant *wpa_s,
					    struct wpa_scan_results *scan_res)
{
	struct dpp_bootstrap_info *bi = wpa_s->dpp_chirp_bi;

	if (!bi && !wpa_s->dpp_reconfig_ssid)
		return;

	if (!wpa_s->dpp_chirp_scan_retries) {
		os_free(wpa_s->dpp_chirp_freqs_khz);
		wpa_s->dpp_chirp_freqs_khz = wpas_dpp_presence_ann_channels(wpa_s, bi);
	}

	wpa_s->dpp_chirp_scan_retries++;
	wpas_dpp_presence_ann_append_scan_results(wpa_s, &wpa_s->dpp_chirp_freqs_khz);

	if (wpa_s->dpp_chirp_scan_retries < DPP_PRESENCE_ANNOUNCEMENT_SCAN_TRIES) {
		wpa_s->scan_req = MANUAL_SCAN_REQ;
		wpa_s->scan_res_handler = wpas_dpp_chirp_scan_res_handler;
		wpa_s->next_scan_dwell_duration = DPP_RETRY_SCAN_DWELL_TU;
		wpa_supplicant_req_scan(wpa_s, 0, 500000);
		return;
	}

	wpa_s->dpp_chirp_scan_retries = 0;
	wpa_s->dpp_chirp_scan_done = 1;
	log_dpp_presence_ann_channels(wpa_s, wpa_s->dpp_chirp_freqs_khz);

	if (!wpa_s->dpp_chirp_freqs_khz ||
	    eloop_register_timeout(0, 0, wpas_dpp_chirp_next, wpa_s, NULL) < 0)
		wpas_dpp_chirp_stop(wpa_s);
}


static void wpas_dpp_chirp_next(void *eloop_ctx, void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;
	int i;

	if (wpa_s->dpp_chirp_listen)
		wpas_dpp_listen_stop(wpa_s);

	if (wpa_s->dpp_chirp_freq_khz == 0) {
		if (wpa_s->dpp_chirp_round % 4 == 0 &&
		    !wpa_s->dpp_chirp_scan_done) {
			if (wpas_scan_scheduled(wpa_s)) {
				wpa_printf(MSG_DEBUG,
					   "DPP: Deferring chirp scan because another scan is planned already");
				if (eloop_register_timeout(1, 0,
							   wpas_dpp_chirp_next,
							   wpa_s, NULL) < 0) {
					wpas_dpp_chirp_stop(wpa_s);
					return;
				}
				return;
			}
			wpa_printf(MSG_DEBUG,
				   "DPP: Update channel list for chirping");
			wpa_s->scan_req = MANUAL_SCAN_REQ;
			wpa_s->scan_res_handler =
				wpas_dpp_chirp_scan_res_handler;
			wpa_s->dpp_chirp_scan_retries = 0;
			wpa_supplicant_req_scan(wpa_s, 0, 0);
			return;
		}
		wpa_s->dpp_chirp_freq_khz = wpa_s->dpp_chirp_freqs_khz[0];
		wpa_s->dpp_chirp_round++;
		wpa_printf(MSG_DEBUG, "DPP: Start chirping round %d",
			   wpa_s->dpp_chirp_round);
	} else {
		for (i = 0; wpa_s->dpp_chirp_freqs_khz[i]; i++)
			if (wpa_s->dpp_chirp_freqs_khz[i] == wpa_s->dpp_chirp_freq_khz)
				break;
		if (!wpa_s->dpp_chirp_freqs_khz[i]) {
			wpa_printf(MSG_INFO,
				   "DPP: Previous chirp freq %d not found",
				   wpa_s->dpp_chirp_freq_khz);
			return;
		}
		i++;
		if (wpa_s->dpp_chirp_freqs_khz[i]) {
			wpa_s->dpp_chirp_freq_khz = wpa_s->dpp_chirp_freqs_khz[i];
		} else {
			wpa_s->dpp_chirp_iter--;
			if (wpa_s->dpp_chirp_iter <= 0 &&
			    !wpa_s->conf->dpp_chirp_forever) {
				wpa_printf(MSG_DEBUG,
					   "DPP: Chirping iterations completed");
				wpas_dpp_chirp_stop(wpa_s);
				return;
			}
			wpa_s->dpp_chirp_freq_khz = 0;
			wpa_s->dpp_chirp_scan_done = 0;
			if (eloop_register_timeout(30, 0, wpas_dpp_chirp_next,
						   wpa_s, NULL) < 0) {
				wpas_dpp_chirp_stop(wpa_s);
				return;
			}
			if (wpa_s->dpp_chirp_listen) {
				wpa_printf(MSG_DEBUG,
					   "DPP: Listen on %d.%03d MHz during chirp 30 second wait",
					wpa_s->dpp_chirp_listen, wpa_s->dpp_chirp_listen_offset);
				wpas_dpp_listen_start(wpa_s,
					wpa_s->dpp_chirp_listen, wpa_s->dpp_chirp_listen_offset);
			} else {
				wpa_printf(MSG_DEBUG,
					   "DPP: Wait 30 seconds before starting the next chirping round");
			}
			return;
		}
	}

	wpas_dpp_chirp_start(wpa_s);
}


static bool wpas_dpp_chirp_forever_active(struct wpa_supplicant *wpa_s)
{
	return wpa_s->dpp && wpa_s->conf->dpp_chirp_forever && !wpa_s->conf->ssid;
}


static int wpas_dpp_chirp_forever(struct wpa_supplicant *wpa_s)
{
	if (!wpas_dpp_chirp_forever_active(wpa_s))
		return -1; /* chirp forever disabled and/or in provisioned state */

	eloop_cancel_timeout(wpas_dpp_chirp_forever_cb, wpa_s, NULL);
	return wpas_dpp_chirp(wpa_s, "dpp_chirp own=1");
}

/*
 * One-shot: fires once, a fixed delay after wpas_dpp_init()/push button/
 * bootstrap generation, to kick off the very first round of chirping.
 */
static void wpas_dpp_chirp_forever_cb(void *eloop_ctx, void *timeout_ctx)
{
	(void) wpas_dpp_chirp_forever((struct wpa_supplicant *)eloop_ctx);
}

static void wpas_dpp_chirp_forever_start_after(struct wpa_supplicant *wpa_s,
	unsigned int secs)
{
	if (!wpas_dpp_chirp_forever_active(wpa_s))
		return;

	eloop_register_timeout(secs, 0,  wpas_dpp_chirp_forever_cb, wpa_s, NULL);
	eloop_register_timeout(secs + CHIRP_FOREVER_WATCHDOG_INTERVAL_S, 0,
			       wpas_dpp_chirp_forever_watchdog_cb,
			       wpa_s, NULL);
}


/*
 * Periodic fallback: Once chirping has started, this is invoked every
 * CHIRP_FOREVER_WATCHDOG_INTERVAL_S seconds and restarts chirping whenever
 * an unprovisioned device is idle.
 */
static void wpas_dpp_chirp_forever_watchdog_cb(void *eloop_ctx, void *timeout_ctx)
{
	int ret;
	struct wpa_supplicant *wpa_s = eloop_ctx;
	struct dpp_session *sess;

	if (!wpas_dpp_chirp_forever_active(wpa_s))
		return;

	sess = wpas_dpp_exchange_sess(wpa_s);
	if (sess) {
		wpa_printf(MSG_DEBUG,
			   "DPP: Watchdog: session %u (%s) in progress, reached %s",
			   sess->id, dpp_method_slug(sess->method),
			   dpp_stage_slug(sess->stage));
		goto rearm;
	}

	if (wpa_s->dpp_presence_announcement)
		goto rearm; /* already chirping */

	dpp_session_end_if_engaged(wpa_s, &wpa_s->dpp_chirp_sess,
				   dpp_session_stall_reason(&wpa_s->dpp_chirp_sess));

	ret = wpas_dpp_chirp_forever(wpa_s);
	wpa_printf((ret == 0) ? MSG_INFO : MSG_ERROR,
		   "DPP: Watchdog: restarting chirp forever%s",
		   (ret == 0) ? "" : " failed");
rearm:
	eloop_register_timeout(CHIRP_FOREVER_WATCHDOG_INTERVAL_S, 0,
			       wpas_dpp_chirp_forever_watchdog_cb, wpa_s, NULL);
}

int wpas_dpp_chirp(struct wpa_supplicant *wpa_s, const char *cmd)
{
	const char *pos;
	int iter = 1, listen_freq = 0;
	struct dpp_bootstrap_info *bi;

	pos = os_strstr(cmd, " own=");
	if (!pos)
		return -1;
	pos += 5;
	bi = dpp_bootstrap_get_id(wpa_s->dpp, atoi(pos));
	if (!bi) {
		wpa_printf(MSG_INFO,
			   "DPP: Identified bootstrap info not found");
		return -1;
	}

	pos = os_strstr(cmd, " iter=");
	if (pos) {
		iter = atoi(pos + 6);
		if (iter <= 0)
			return -1;
	}

	pos = os_strstr(cmd, " listen=");
	if (pos) {
		listen_freq = atoi(pos + 8);
		if (listen_freq <= 0)
			return -1;
	}

	wpas_dpp_chirp_stop(wpa_s);
	wpa_s->dpp_allowed_roles = DPP_CAPAB_ENROLLEE;
	wpa_s->dpp_netrole = DPP_NETROLE_STA;
	wpa_s->dpp_qr_mutual = 0;
	wpa_s->dpp_chirp_bi = bi;
	wpa_s->dpp_presence_announcement = dpp_build_presence_announcement(bi);
	if (!wpa_s->dpp_presence_announcement)
		return -1;
	dpp_session_end_if_engaged(wpa_s, &wpa_s->dpp_chirp_sess,
				   dpp_session_stall_reason(&wpa_s->dpp_chirp_sess));
	dpp_session_begin(wpa_s, &wpa_s->dpp_chirp_sess, DPP_METHOD_CHIRP,
			  DPP_ROLE_ENROLLEE);
	dpp_session_note_bootstrap_id_own(&wpa_s->dpp_chirp_sess, bi->id);
	wpa_s->dpp_chirp_iter = iter;
	wpa_s->dpp_chirp_round = 0;
	wpa_s->dpp_chirp_scan_done = 0;
	wpa_s->dpp_chirp_listen = listen_freq;
	wpa_supplicant_cancel_sched_scan(wpa_s);
	wpas_dpp_leave_network(wpa_s);

	if (eloop_register_timeout(0, 0, wpas_dpp_chirp_next, wpa_s, NULL) < 0)
		return -1;
	MORSE_DPP_EVT_CALL_NOARGS(MORSE_DPP_EVT_CHIRP_STARTED);
	return 0;
}


void wpas_dpp_chirp_stop(struct wpa_supplicant *wpa_s)
{
	/* Chirp stopping does not mean that we can't have a session
	 * inspired by the chirp, so no dpp_session_end() here.
	 */
	if (wpa_s->dpp_presence_announcement ||
	    wpa_s->dpp_reconfig_ssid) {
		offchannel_send_action_done(wpa_s);
		wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_CHIRP_STOPPED);
		MORSE_DPP_EVT_CALL_NOARGS(MORSE_DPP_EVT_CHIRP_STOPPED);
	}
	wpa_s->dpp_chirp_bi = NULL;
	wpabuf_free(wpa_s->dpp_presence_announcement);
	wpa_s->dpp_presence_announcement = NULL;
	if (wpa_s->dpp_chirp_listen)
		wpas_dpp_listen_stop(wpa_s);
	wpa_s->dpp_chirp_listen = 0;
	wpa_s->dpp_chirp_freq_khz = 0;
	os_free(wpa_s->dpp_chirp_freqs_khz);
	wpa_s->dpp_chirp_freqs_khz = NULL;
	eloop_cancel_timeout(wpas_dpp_chirp_next, wpa_s, NULL);
	eloop_cancel_timeout(wpas_dpp_chirp_timeout, wpa_s, NULL);
	eloop_cancel_timeout(wpas_dpp_chirp_tx_status_timeout, wpa_s, NULL);
	if (wpa_s->scan_res_handler == wpas_dpp_chirp_scan_res_handler) {
		wpas_abort_ongoing_scan(wpa_s);
		wpa_s->scan_res_handler = NULL;
	}
}


int wpas_dpp_reconfig(struct wpa_supplicant *wpa_s, const char *cmd)
{
	struct wpa_ssid *ssid;
	int iter = 1;
	const char *pos;

	ssid = wpa_config_get_network(wpa_s->conf, atoi(cmd));
	if (!ssid || !ssid->dpp_connector || !ssid->dpp_netaccesskey ||
	    !ssid->dpp_csign) {
		wpa_printf(MSG_INFO,
			   "DPP: Not a valid network profile for reconfiguration");
		return -1;
	}

	pos = os_strstr(cmd, " iter=");
	if (pos) {
		iter = atoi(pos + 6);
		if (iter <= 0)
			return -1;
	}

	if (wpa_s->dpp_auth) {
		wpa_printf(MSG_INFO,
			   "DPP: Not ready to start reconfiguration - pending authentication exchange in progress");
		return -1;
	}

	dpp_free_reconfig_id(wpa_s->dpp_reconfig_id);
	wpa_s->dpp_reconfig_id = dpp_gen_reconfig_id(ssid->dpp_csign,
						     ssid->dpp_csign_len,
						     ssid->dpp_pp_key,
						     ssid->dpp_pp_key_len);
	if (!wpa_s->dpp_reconfig_id) {
		wpa_printf(MSG_INFO,
			   "DPP: Failed to generate E-id for reconfiguration");
		return -1;
	}
	if (wpa_s->wpa_state >= WPA_AUTHENTICATING) {
		wpa_printf(MSG_DEBUG, "DPP: Disconnect for reconfiguration");
		wpa_s->own_disconnect_req = 1;
		wpa_supplicant_deauthenticate(
			wpa_s, WLAN_REASON_DEAUTH_LEAVING);
	}
	wpas_dpp_chirp_stop(wpa_s);
	wpa_s->dpp_allowed_roles = DPP_CAPAB_ENROLLEE;
	wpa_s->dpp_netrole = DPP_NETROLE_STA;
	wpa_s->dpp_qr_mutual = 0;
	wpa_s->dpp_reconfig_ssid = ssid;
	wpa_s->dpp_reconfig_ssid_id = ssid->id;
	dpp_session_end_if_engaged(wpa_s, &wpa_s->dpp_chirp_sess,
				   dpp_session_stall_reason(&wpa_s->dpp_chirp_sess));
	dpp_session_begin(wpa_s, &wpa_s->dpp_chirp_sess, DPP_METHOD_RECONFIG,
			  DPP_ROLE_ENROLLEE);
	wpa_s->dpp_chirp_iter = iter;
	wpa_s->dpp_chirp_round = 0;
	wpa_s->dpp_chirp_scan_done = 0;
	wpa_s->dpp_chirp_listen = 0;

	return eloop_register_timeout(0, 0, wpas_dpp_chirp_next, wpa_s, NULL);
}


int wpas_dpp_ca_set(struct wpa_supplicant *wpa_s, const char *cmd)
{
	int peer = -1;
	const char *pos, *value;
	struct dpp_authentication *auth = wpa_s->dpp_auth;
	u8 *bin;
	size_t bin_len;
	struct wpabuf *buf;
	bool tcp = false;

	pos = os_strstr(cmd, " peer=");
	if (pos) {
		peer = atoi(pos + 6);
		if (!auth || !auth->waiting_cert ||
		    (auth->peer_bi &&
		     (unsigned int) peer != auth->peer_bi->id)) {
			auth = dpp_controller_get_auth(wpa_s->dpp, peer);
			tcp = true;
		}
	}

	if (!auth || !auth->waiting_cert) {
		wpa_printf(MSG_INFO,
			   "DPP: No authentication exchange waiting for certificate information");
		return -1;
	}

	if (peer >= 0 &&
	    (!auth->peer_bi ||
	     (unsigned int) peer != auth->peer_bi->id) &&
	    (!auth->tmp_peer_bi ||
	     (unsigned int) peer != auth->tmp_peer_bi->id)) {
		wpa_printf(MSG_INFO, "DPP: Peer mismatch");
		return -1;
	}

	pos = os_strstr(cmd, " value=");
	if (!pos)
		return -1;
	value = pos + 7;

	pos = os_strstr(cmd, " name=");
	if (!pos)
		return -1;
	pos += 6;

	if (os_strncmp(pos, "status ", 7) == 0) {
		auth->force_conf_resp_status = atoi(value);
		return wpas_dpp_build_conf_resp(wpa_s, auth, tcp);
	}

	if (os_strncmp(pos, "trustedEapServerName ", 21) == 0) {
		os_free(auth->trusted_eap_server_name);
		auth->trusted_eap_server_name = os_strdup(value);
		return auth->trusted_eap_server_name ? 0 : -1;
	}

	bin = base64_decode(value, os_strlen(value), &bin_len);
	if (!bin)
		return -1;
	buf = wpabuf_alloc_copy(bin, bin_len);
	os_free(bin);

	if (os_strncmp(pos, "caCert ", 7) == 0) {
		wpabuf_free(auth->cacert);
		auth->cacert = buf;
		return 0;
	}

	if (os_strncmp(pos, "certBag ", 8) == 0) {
		wpabuf_free(auth->certbag);
		auth->certbag = buf;
		return wpas_dpp_build_conf_resp(wpa_s, auth, tcp);
	}

	wpabuf_free(buf);
	return -1;
}

#endif /* CONFIG_DPP2 */


#ifdef CONFIG_DPP3

#define DPP_PB_ANNOUNCE_PER_CHAN 3

static int wpas_dpp_pb_announce(struct wpa_supplicant *wpa_s, int freq, int freq_offset);


static void wpas_dpp_pb_tx_status(struct wpa_supplicant *wpa_s,
				  unsigned int freq, unsigned int freq_offset,
				  const u8 *dst,
				  const u8 *src, const u8 *bssid,
				  const u8 *data, size_t data_len,
				  enum offchannel_send_action_result result)
{
	dpp_session_note_tx(&wpa_s->dpp_pb_sess, dst,
			     wpas_dpp_sess_freq_khz(freq, freq_offset),
			     wpas_dpp_tx_status_to_session(result),
			     wpa_s->conf->country);
	dpp_session_progress(&wpa_s->dpp_pb_sess, DPP_STAGE_PB_ANNOUNCE);

	if (result == OFFCHANNEL_SEND_ACTION_FAILED) {
		wpa_printf(MSG_INFO,
			   "DPP: Failed to send push button announcement on %d.%03d MHz",
			   freq, freq_offset);
		if (eloop_register_timeout(0, 0, wpas_dpp_pb_next,
					   wpa_s, NULL) < 0)
			wpas_dpp_push_button_stop(wpa_s);
		return;
	}

	wpa_printf(MSG_DEBUG, "DPP: Push button announcement on %d.%03d MHz sent",
		   freq, freq_offset);
	if (wpa_s->dpp_pb_discovery_done) {
		wpa_s->dpp_pb_announce_count = 0;
		wpa_printf(MSG_DEBUG,
			   "DPP: Wait for push button announcement response and PKEX on %d.%03d MHz",
			   freq, freq_offset);
		if (eloop_register_timeout(0, 500000, wpas_dpp_pb_next,
					   wpa_s, NULL) < 0)
			wpas_dpp_push_button_stop(wpa_s);
		return;
	} else if (wpa_s->dpp_pb_announce_count >= DPP_PB_ANNOUNCE_PER_CHAN) {
		wpa_printf(MSG_DEBUG,
			   "DPP: Wait for push button announcement response on %d.%03d MHz",
			   freq, freq_offset);
		if (eloop_register_timeout(0, 50000, wpas_dpp_pb_next,
					   wpa_s, NULL) < 0)
			wpas_dpp_push_button_stop(wpa_s);
		return;
	}

	if (wpas_dpp_pb_announce(wpa_s, freq, freq_offset) < 0)
		wpas_dpp_push_button_stop(wpa_s);
}


static int wpas_dpp_pb_announce(struct wpa_supplicant *wpa_s, int freq, int freq_offset)
{
	struct wpabuf *msg;
	int type;

	msg = wpa_s->dpp_pb_announcement;
	if (!msg)
		return -1;

	wpa_s->dpp_pb_announce_count++;
	wpa_printf(MSG_DEBUG,
		   "DPP: Send push button announcement %d/%d (%d.%03d MHz)",
		   wpa_s->dpp_pb_announce_count, DPP_PB_ANNOUNCE_PER_CHAN,
		   freq, freq_offset);

	type = DPP_PA_PB_PRESENCE_ANNOUNCEMENT;
	if (wpa_s->dpp_pb_announce_count == 1)
		wpa_msg(wpa_s, MSG_INFO,
			DPP_EVENT_TX "dst=" MACSTR
			" freq=%d freq_offset=%d chan=%d type=%d type_str=%s",
			MAC2STR(broadcast), freq, freq_offset,
			ieee80211_freq_to_display_chan(freq, freq_offset, wpa_s->conf->country),
			type, dpp_pa_frame_type_txt(type));
	if (offchannel_send_action(
		    wpa_s, freq, freq_offset, broadcast, wpa_s->own_addr, broadcast,
		    wpabuf_head(msg), wpabuf_len(msg),
		    1000, wpas_dpp_pb_tx_status, 0) < 0)
		return -1;

	return 0;
}

static void wpas_dpp_pb_discovery_t1e(void *eloop_ctx, void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;

	wpa_printf(MSG_DEBUG, "DPP: Push button T1e timeout expired");
	if (!wpa_s->dpp_pb_discovery_done)
		offchannel_send_action_done(wpa_s);
	wpas_dpp_push_button_stop(wpa_s);
}

static void wpas_dpp_pb_discovery_t2e(void *eloop_ctx, void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;

	wpa_printf(MSG_DEBUG, "DPP: Push button T2e timeout expired");
	if (!wpa_s->dpp_pb_discovery_done)
		offchannel_send_action_done(wpa_s);
	wpas_dpp_push_button_stop(wpa_s);
}

static void wpas_dpp_pb_next(void *eloop_ctx, void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;
	int freq;
	int freq_offset;

	if (!wpa_s->dpp_pb_freqs_khz)
		return;

	if (!wpa_s->dpp_pb_discovery_done)
		offchannel_send_action_done(wpa_s);

	if (wpa_s->dpp_pb_freq_idx >= int_array_len(wpa_s->dpp_pb_freqs_khz)) {
		wpa_printf(MSG_DEBUG,
				"DPP: Completed push button announcement round");
		wpa_s->dpp_pb_freq_idx = 0;
	}

	if (!wpa_s->dpp_pb_freq_idx) {
		switch (wpa_s->dpp_pb_discovery_round) {
		case DPP_PB_DISCOVERY_NOT_STARTED:
			wpa_s->dpp_pb_discovery_round = DPP_PB_DISCOVERY_ROUND_1;
			if (eloop_register_timeout(30, 0, wpas_dpp_pb_discovery_t1e,
						   wpa_s, NULL) < 0) {
				wpas_dpp_push_button_stop(wpa_s);
				return;
			}
			break;
		case DPP_PB_DISCOVERY_ROUND_1:
			if (wpa_s->dpp_pb_resp_freq)
				wpa_s->dpp_pb_discovery_round = DPP_PB_DISCOVERY_ROUND_2;
			break;
		case DPP_PB_DISCOVERY_ROUND_2:
			wpa_s->dpp_pb_discovery_round = DPP_PB_DISCOVERY_ROUND_3A;
			wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_PB_STATUS
				"wait for AP/Configurator to allow PKEX to be initiated");
			eloop_cancel_timeout(wpas_dpp_pb_discovery_t1e, wpa_s, NULL);
			if (eloop_register_timeout(30, 0, wpas_dpp_pb_discovery_t2e,
						wpa_s, NULL) < 0) {
				wpas_dpp_push_button_stop(wpa_s);
				return;
			}

			if (eloop_register_timeout(10, 0, wpas_dpp_pb_next, wpa_s, NULL) < 0) {
				wpas_dpp_push_button_stop(wpa_s);
				return;
			}
			return;
		case DPP_PB_DISCOVERY_ROUND_3A:
			wpa_s->dpp_pb_discovery_round = DPP_PB_DISCOVERY_ROUND_3B;
			break;
		case DPP_PB_DISCOVERY_ROUND_3B:
			wpa_s->dpp_pb_discovery_round = DPP_PB_DISCOVERY_ROUND_3C;
			wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_PB_STATUS
				"start push button PKEX responder on the discovered channel (%d.%03d MHz)",
				wpa_s->dpp_pb_resp_freq, wpa_s->dpp_pb_resp_freq_offset);
			wpa_s->dpp_pb_discovery_done = true;

			wpa_s->dpp_pkex_bi = wpa_s->dpp_pb_bi;

			os_free(wpa_s->dpp_pkex_code);
			wpa_s->dpp_pkex_code = os_memdup(
				wpa_s->dpp_pb_c_nonce,
				wpa_s->dpp_pb_c_nonce_len);
			wpa_s->dpp_pkex_code_len =
				wpa_s->dpp_pb_c_nonce_len;

			os_free(wpa_s->dpp_pkex_identifier);
			wpa_s->dpp_pkex_identifier =
				os_strdup("PBPKEX");

			if (!wpa_s->dpp_pkex_code ||
				!wpa_s->dpp_pkex_identifier) {
				wpas_dpp_push_button_stop(wpa_s);
				return;
			}

			wpa_s->dpp_pkex_ver = PKEX_VER_ONLY_2;

			os_free(wpa_s->dpp_pkex_auth_cmd);
			wpa_s->dpp_pkex_auth_cmd = NULL;
			break;
		case DPP_PB_DISCOVERY_ROUND_3C:
			break;
		default:
			wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_PB_STATUS "invalid discovery round");
			wpas_dpp_push_button_stop(wpa_s);
			return;
		}
	}

	if (wpa_s->dpp_pb_discovery_done) {
		freq = wpa_s->dpp_pb_resp_freq;
		freq_offset = wpa_s->dpp_pb_resp_freq_offset;
	} else {
		freq = wpa_s->dpp_pb_freqs_khz[wpa_s->dpp_pb_freq_idx] / 1000;
		freq_offset = wpa_s->dpp_pb_freqs_khz[wpa_s->dpp_pb_freq_idx] % 1000;
		wpa_s->dpp_pb_freq_idx++;
	}
	wpa_s->dpp_pb_announce_count = 0;
	if (!wpa_s->dpp_pb_announcement) {
		wpa_printf(MSG_DEBUG, "DPP: Push button announcements stopped");
		return;
	}
	if (wpas_dpp_pb_announce(wpa_s, freq, freq_offset) < 0) {
		wpas_dpp_push_button_stop(wpa_s);
		return;
	}
}


static void wpas_dpp_push_button_expire(void *eloop_ctx, void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;

	wpa_printf(MSG_DEBUG,
		   "DPP: Active push button Configurator mode expired");
	wpas_dpp_push_button_stop(wpa_s);
}


static int wpas_dpp_push_button_configurator(struct wpa_supplicant *wpa_s,
					     const char *cmd)
{
	wpa_s->dpp_pb_configurator = true;
	dpp_session_end(wpa_s, &wpa_s->dpp_pb_sess, DPP_RESULT_REPLACED_BY_PB);
	dpp_session_begin(wpa_s, &wpa_s->dpp_pb_sess, DPP_METHOD_PUSH_BUTTON,
			  DPP_ROLE_CONFIGURATOR);
	wpa_s->dpp_pb_announce_time.sec = 0;
	wpa_s->dpp_pb_announce_time.usec = 0;
	str_clear_free(wpa_s->dpp_pb_cmd);
	wpa_s->dpp_pb_cmd = NULL;
	if (cmd) {
		wpa_s->dpp_pb_cmd = os_strdup(cmd);
		if (!wpa_s->dpp_pb_cmd)
			return -1;
	}
	eloop_register_timeout(100, 0, wpas_dpp_push_button_expire,
			       wpa_s, NULL);

	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_PB_STATUS "started");
	return 0;
}


static void wpas_dpp_pb_scan_res_handler(struct wpa_supplicant *wpa_s,
					 struct wpa_scan_results *scan_res)
{
	if (!wpa_s->dpp_pb_time.sec && !wpa_s->dpp_pb_time.usec)
		return;

	if (!wpa_s->dpp_pb_scan_retries) {
		os_free(wpa_s->dpp_pb_freqs_khz);
		wpa_s->dpp_pb_freqs_khz = wpas_dpp_presence_ann_channels(wpa_s, NULL);
	}

	wpa_s->dpp_pb_scan_retries++;
	wpas_dpp_presence_ann_append_scan_results(wpa_s, &wpa_s->dpp_pb_freqs_khz);

	if (wpa_s->dpp_pb_scan_retries < DPP_PRESENCE_ANNOUNCEMENT_SCAN_TRIES) {
		wpa_s->scan_req = MANUAL_SCAN_REQ;
		wpa_s->scan_res_handler = wpas_dpp_pb_scan_res_handler;
		wpa_s->next_scan_dwell_duration = DPP_RETRY_SCAN_DWELL_TU;
		wpa_supplicant_cancel_sched_scan(wpa_s);
		wpa_supplicant_req_scan(wpa_s, 0, 500000);
		return;
	}

	wpa_s->dpp_pb_scan_retries = 0;
	log_dpp_presence_ann_channels(wpa_s, wpa_s->dpp_pb_freqs_khz);

	wpa_printf(MSG_DEBUG, "DPP: Scan completed for PB discovery");
	if (!wpa_s->dpp_pb_freqs_khz ||
	    eloop_register_timeout(0, 0, wpas_dpp_pb_next, wpa_s, NULL) < 0)
		wpas_dpp_push_button_stop(wpa_s);
}


int wpas_dpp_push_button(struct wpa_supplicant *wpa_s, const char *cmd)
{
	int res;

	if (!wpa_s->dpp)
		return -1;

	dpp_session_end(wpa_s, &wpa_s->dpp_pb_sess, DPP_RESULT_REPLACED_BY_PB);
	wpas_dpp_stop(wpa_s);
	wpas_dpp_chirp_stop(wpa_s);
	eloop_cancel_timeout(wpas_dpp_chirp_forever_cb, wpa_s, NULL);

	os_get_reltime(&wpa_s->dpp_pb_time);

	if (cmd &&
	    (os_strstr(cmd, " role=configurator") ||
	     os_strstr(cmd, " conf="))) {
		res = wpas_dpp_push_button_configurator(wpa_s, cmd);
		goto out;
	}

	wpa_s->dpp_pb_configurator = false;
	wpas_dpp_leave_network(wpa_s);
	dpp_session_begin(wpa_s, &wpa_s->dpp_pb_sess, DPP_METHOD_PUSH_BUTTON,
			  DPP_ROLE_ENROLLEE);

	wpa_s->dpp_pb_freq_idx = 0;
	wpa_s->dpp_pb_discovery_round = DPP_PB_DISCOVERY_NOT_STARTED;

	res = dpp_bootstrap_gen(wpa_s->dpp, "type=pkex");
	if (res < 0) {
		res = -1;
		goto out;
	}

	wpa_s->dpp_pb_bi = dpp_bootstrap_get_id(wpa_s->dpp, res);
	if (!wpa_s->dpp_pb_bi) {
		res = -1;
		goto out;
	}
	dpp_session_note_bootstrap_id_own(&wpa_s->dpp_pb_sess,
					  wpa_s->dpp_pb_bi->id);

	wpa_s->dpp_allowed_roles = DPP_CAPAB_ENROLLEE;
	wpa_s->dpp_netrole = DPP_NETROLE_STA;
	wpa_s->dpp_qr_mutual = 0;
	wpa_s->dpp_pb_announcement =
		dpp_build_pb_announcement(wpa_s->dpp_pb_bi);
	if (!wpa_s->dpp_pb_announcement) {
		res = -1;
		goto out;
	}

	wpa_printf(MSG_DEBUG,
		   "DPP: Scan to create channel list for PB discovery");
	wpa_s->scan_req = MANUAL_SCAN_REQ;
	wpa_s->scan_res_handler = wpas_dpp_pb_scan_res_handler;
	wpa_s->dpp_pb_scan_retries = 0;
	wpa_supplicant_cancel_sched_scan(wpa_s);
	wpa_supplicant_req_scan(wpa_s, 0, 0);
	wpa_msg(wpa_s, MSG_INFO, DPP_EVENT_PB_STATUS "started");
	MORSE_DPP_EVT_CALL_NOARGS(MORSE_DPP_EVT_PB_STARTED);

	res = 0;
out:
	if (res)
		wpas_dpp_push_button_stop(wpa_s);

	return res;
}


void wpas_dpp_push_button_stop(struct wpa_supplicant *wpa_s)
{
	struct dpp_session *sess;

	if (!wpa_s->dpp)
		return;

	sess = wpas_dpp_pb_sess(wpa_s);
	if (sess)
		dpp_session_end(wpa_s, sess, dpp_session_stall_reason(sess));

	os_free(wpa_s->dpp_pb_freqs_khz);
	wpa_s->dpp_pb_freqs_khz = NULL;
	wpabuf_free(wpa_s->dpp_pb_announcement);
	wpa_s->dpp_pb_announcement = NULL;
	if (wpa_s->dpp_pb_bi) {
		char id[20];

		if (wpa_s->dpp_pb_bi == wpa_s->dpp_pkex_bi)
			wpa_s->dpp_pkex_bi = NULL;
		os_snprintf(id, sizeof(id), "%u", wpa_s->dpp_pb_bi->id);
		dpp_bootstrap_remove(wpa_s->dpp, id);
		wpa_s->dpp_pb_bi = NULL;
	}

	wpa_s->dpp_pb_resp_freq = 0;
	wpa_s->dpp_pb_discovery_round = DPP_PB_DISCOVERY_NOT_STARTED;
	wpa_s->dpp_pb_discovery_done = false;
	os_free(wpa_s->dpp_pb_cmd);
	wpa_s->dpp_pb_cmd = NULL;

	eloop_cancel_timeout(wpas_dpp_pb_next, wpa_s, NULL);
	eloop_cancel_timeout(wpas_dpp_push_button_expire, wpa_s, NULL);
	eloop_cancel_timeout(wpas_dpp_pb_discovery_t1e, wpa_s, NULL);
	eloop_cancel_timeout(wpas_dpp_pb_discovery_t2e, wpa_s, NULL);
	if (wpas_dpp_pb_active(wpa_s))
		wpa_printf(MSG_DEBUG, "DPP: Stop active push button mode");
	wpa_s->dpp_pb_time.sec = 0;
	wpa_s->dpp_pb_time.usec = 0;
	dpp_pkex_free(wpa_s->dpp_pkex);
	wpa_s->dpp_pkex = NULL;
	os_free(wpa_s->dpp_pkex_auth_cmd);
	wpa_s->dpp_pkex_auth_cmd = NULL;

	str_clear_free(wpa_s->dpp_pb_cmd);
	wpa_s->dpp_pb_cmd = NULL;

	if (wpa_s->scan_res_handler == wpas_dpp_pb_scan_res_handler) {
		wpas_abort_ongoing_scan(wpa_s);
		wpa_s->scan_res_handler = NULL;
	}

	offchannel_send_action_done(wpa_s);
}

#endif /* CONFIG_DPP3 */
