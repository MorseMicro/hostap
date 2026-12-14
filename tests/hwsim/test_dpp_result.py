# Test cases for DPP session outcome reporting (DPP-RESULT)
# Copyright (c) 2025, Morse Micro
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import logging
logger = logging.getLogger()

import hostapd
from test_dpp import check_dpp_capab, wait_auth_success, \
    run_init_incompatible_roles, run_dpp_conn_status, rx_process_frame
from test_dpp3 import dpp_pb_ap
from utils import *

def parse_dpp_result(ev):
    """Split a DPP-RESULT event line into a dict of its key=value fields.

    Every field is a slug or a number, so a plain split on spaces is enough.
    """
    res = {}
    for i in ev.split(' '):
        a = i.split('=', 1)
        if len(a) == 2:
            res[a[0]] = a[1]
    return res

def wait_dpp_result(dev, timeout=30):
    ev = dev.wait_event(["DPP-RESULT"], timeout=timeout)
    if ev is None:
        raise Exception("No DPP-RESULT reported")
    logger.info("DPP-RESULT: " + ev)
    return parse_dpp_result(ev)

def expect_dpp_result(dev, result=None, method=None, role=None, timeout=30):
    res = wait_dpp_result(dev, timeout=timeout)
    for name, expected in [('result', result), ('method', method),
                           ('role', role)]:
        if expected is not None and res.get(name) != expected:
            raise Exception("Unexpected DPP-RESULT %s=%s (expected %s)" %
                            (name, res.get(name), expected))
    if 'id' not in res:
        raise Exception("DPP-RESULT did not include a session id")
    return res

def expect_no_more_dpp_result(dev, timeout=2):
    """A session must report exactly one terminal outcome."""
    ev = dev.wait_event(["DPP-RESULT"], timeout=timeout)
    if ev is not None:
        raise Exception("More than one DPP-RESULT reported: " + ev)

def expect_no_pb_result(dev, timeout=2):
    ev = dev.wait_event(["DPP-PB-RESULT"], timeout=timeout)
    if ev is not None:
        raise Exception("Unexpected DPP-PB-RESULT for a non-push-button session: " + ev)

def test_dpp_result_qr_code(dev, apdev):
    """DPP-RESULT for a QR Code exchange"""
    check_dpp_capab(dev[0])
    check_dpp_capab(dev[1])

    conf_id = dev[1].dpp_configurator_add()
    id0 = dev[0].dpp_bootstrap_gen(chan="81/1", mac=True)
    uri0 = dev[0].request("DPP_BOOTSTRAP_GET_URI %d" % id0)

    dev[0].dpp_listen(2412)
    dev[1].dpp_auth_init(uri=uri0, configurator=conf_id, conf="sta-dpp")
    wait_auth_success(dev[0], dev[1], configurator=dev[1], enrollee=dev[0],
                      stop_responder=True)

    # Enrollee side
    res = expect_dpp_result(dev[0], result="success", method="qr-code",
                            role="enrollee", timeout=10)
    expect_no_more_dpp_result(dev[0])
    # Configurator side
    expect_dpp_result(dev[1], result="success", method="qr-code",
                      role="configurator", timeout=10)
    expect_no_more_dpp_result(dev[1])

def test_dpp_result_qr_code_no_pb_result(dev, apdev):
    """DPP-PB-RESULT is not reported for a QR Code exchange"""
    # Regression test: a successful configuration object used to be reported
    # as a push button success regardless of how the session was started.
    check_dpp_capab(dev[0])
    check_dpp_capab(dev[1])

    conf_id = dev[1].dpp_configurator_add()
    id0 = dev[0].dpp_bootstrap_gen(chan="81/1", mac=True)
    uri0 = dev[0].request("DPP_BOOTSTRAP_GET_URI %d" % id0)

    dev[0].dpp_listen(2412)
    dev[1].dpp_auth_init(uri=uri0, configurator=conf_id, conf="sta-dpp")
    wait_auth_success(dev[0], dev[1], configurator=dev[1], enrollee=dev[0],
                      stop_responder=True)
    expect_dpp_result(dev[0], result="success", method="qr-code", timeout=10)
    expect_no_pb_result(dev[0])
    expect_no_pb_result(dev[1])

def test_dpp_result_pb_after_qr_code(dev, apdev):
    """Push button result is still reported after a QR Code exchange"""
    # Regression test: the result-reported flag used to latch across sessions,
    # so a push button session following any other successful session reported
    # no result at all.
    check_dpp_capab(dev[0], min_ver=3)
    check_dpp_capab(dev[1])

    conf_id = dev[1].dpp_configurator_add()
    id0 = dev[0].dpp_bootstrap_gen(chan="81/1", mac=True)
    uri0 = dev[0].request("DPP_BOOTSTRAP_GET_URI %d" % id0)

    dev[0].dpp_listen(2412)
    dev[1].dpp_auth_init(uri=uri0, configurator=conf_id, conf="sta-dpp")
    wait_auth_success(dev[0], dev[1], configurator=dev[1], enrollee=dev[0],
                      stop_responder=True)
    expect_dpp_result(dev[0], result="success", method="qr-code", timeout=10)
    dev[0].dump_monitor()
    dev[1].dump_monitor()

    # Now run a push button session on the same station and require that it
    # reports a result of its own.
    hapd = dpp_pb_ap(apdev[0])
    if "OK" not in hapd.request("DPP_PUSH_BUTTON"):
        raise Exception("Failed to press push button on the AP")
    if "OK" not in dev[0].request("DPP_PUSH_BUTTON"):
        raise Exception("Failed to press push button on the station")
    # The AP deliberately waits up to 15s after discovering the first
    # enrollee before initiating PKEX (to allow other enrollees to be
    # discovered too), on top of however long discovery itself takes, so
    # give this plenty of headroom rather than the default 30s.
    #
    # dpp_session_end() always emits DPP-RESULT before the legacy
    # DPP-PB-RESULT event (for the same session), so wait for DPP-RESULT
    # first -- waiting on DPP-PB-RESULT first would consume and discard
    # the earlier DPP-RESULT event, since wait_event() skips past
    # non-matching events without giving them back.
    expect_dpp_result(dev[0], method="push-button", role="enrollee",
                      timeout=60)
    ev = dev[0].wait_event(["DPP-PB-RESULT"], timeout=10)
    if ev is None:
        raise Exception("No push button result reported on the station")

def test_dpp_result_push_button(dev, apdev):
    """DPP-RESULT for a successful push button session"""
    check_dpp_capab(dev[0], min_ver=3)
    check_sae_capab(dev[0])
    dev[0].set("sae_groups", "")

    hapd = dpp_pb_ap(apdev[0])
    try:
        dev[0].set("dpp_config_processing", "2")
        if "OK" not in hapd.request("DPP_PUSH_BUTTON"):
            raise Exception("Failed to press push button on the AP")
        if "OK" not in dev[0].request("DPP_PUSH_BUTTON"):
            raise Exception("Failed to press push button on the station")
        expect_dpp_result(dev[0], result="success", method="push-button",
                          role="enrollee")
        expect_no_more_dpp_result(dev[0])
        expect_dpp_result(hapd, result="success", method="push-button",
                          role="configurator", timeout=10)
        expect_no_more_dpp_result(hapd)
        dev[0].wait_connected()
    finally:
        dev[0].set("dpp_config_processing", "0", allow_fail=True)

def test_dpp_result_push_button_no_configurator(dev, apdev):
    """DPP-RESULT reason when no configurator answers the push button"""
    check_dpp_capab(dev[0], min_ver=3)

    if "OK" not in dev[0].request("DPP_PUSH_BUTTON"):
        raise Exception("Failed to press push button on the station")
    res = expect_dpp_result(dev[0], method="push-button",
                            role="enrollee", timeout=120)
    # The station never saw a Presence Announcement Response, so it must say
    # so rather than reporting a bare failure.
    if res.get('result') != "pb-no-configurator":
        raise Exception("Unexpected result: " + str(res.get('result')))

def test_dpp_result_push_button_no_enrollee(dev, apdev):
    """DPP-RESULT reason when no enrollee announces itself"""
    check_dpp_capab(dev[0], min_ver=3)

    hapd = dpp_pb_ap(apdev[0])
    if "OK" not in hapd.request("DPP_PUSH_BUTTON"):
        raise Exception("Failed to press push button on the AP")
    res = expect_dpp_result(hapd, method="push-button",
                            role="configurator", timeout=120)
    if res.get('result') != "pb-no-enrollee":
        raise Exception("Unexpected result: " + str(res.get('result')))

def test_dpp_result_push_button_session_overlap(dev, apdev):
    """DPP-RESULT reason for a push button session overlap"""
    check_dpp_capab(dev[0], min_ver=3)
    check_dpp_capab(dev[1], min_ver=3)

    hapd = dpp_pb_ap(apdev[0])
    if "OK" not in dev[0].request("DPP_PUSH_BUTTON"):
        raise Exception("Failed to press push button on station 0")
    if "OK" not in dev[1].request("DPP_PUSH_BUTTON"):
        raise Exception("Failed to press push button on station 1")
    if "OK" not in hapd.request("DPP_PUSH_BUTTON"):
        raise Exception("Failed to press push button on the AP")
    res = expect_dpp_result(hapd, method="push-button",
                            role="configurator", timeout=60)
    if res.get('result') != "pb-session-overlap":
        raise Exception("Unexpected result: " + str(res.get('result')))
    expect_no_more_dpp_result(hapd)

def test_dpp_result_pkex_code_mismatch(dev, apdev):
    """DPP-RESULT reason for a PKEX code mismatch"""
    check_dpp_capab(dev[0])
    check_dpp_capab(dev[1])

    # Only the responder can detect the mismatch: it is the one decrypting
    # the initiator's Commit-Reveal Request with its own code-derived key.
    # The initiator gets no failure indication back and is left to time out
    # on its own, so it cannot be expected to report this specific reason.
    dev[0].dpp_pkex_resp(2437, identifier="test", code="secret")
    dev[1].dpp_pkex_init(identifier="test", code="unknown")
    expect_dpp_result(dev[0], method="pkex", role="enrollee",
                      result="pkex-code-mismatch", timeout=60)

def test_dpp_result_auth_no_response(dev, apdev):
    """DPP-RESULT reason when the responder never answers"""
    check_dpp_capab(dev[0])
    check_dpp_capab(dev[1])

    # Generate a URI for a peer that is not listening.
    id0 = dev[0].dpp_bootstrap_gen(chan="81/1", mac=True)
    uri0 = dev[0].request("DPP_BOOTSTRAP_GET_URI %d" % id0)
    dev[1].set("dpp_init_max_tries", "3")
    dev[1].set("dpp_init_retry_time", "1000")
    dev[1].set("dpp_resp_wait_time", "100")
    dev[1].dpp_auth_init(uri=uri0)
    res = expect_dpp_result(dev[1], method="qr-code",
                            timeout=30)
    if res.get('result') not in ["auth-init-failed", "auth-no-response"]:
        raise Exception("Unexpected result: " + str(res.get('result')))
    expect_no_more_dpp_result(dev[1])

def test_dpp_result_replace_by_auth(dev, apdev):
    """DPP-RESULT result=replaced-by-auth when a session is displaced"""
    check_dpp_capab(dev[0])
    check_dpp_capab(dev[1])

    id0 = dev[0].dpp_bootstrap_gen(chan="81/1", mac=True)
    uri0 = dev[0].request("DPP_BOOTSTRAP_GET_URI %d" % id0)
    dev[1].set("dpp_init_max_tries", "10")
    dev[1].set("dpp_init_retry_time", "10000")
    dev[1].set("dpp_resp_wait_time", "10000")

    peer = dev[1].dpp_auth_init(uri=uri0)
    # Starting a second exchange replaces the single dpp_auth pointer.
    dev[1].dpp_auth_init(peer=peer)
    res = expect_dpp_result(dev[1], timeout=10)
    if res.get('result') != "replaced-by-auth":
        raise Exception("Unexpected result: " + str(res.get('result')))

def test_dpp_result_reported_after_last_frame(dev, apdev):
    """DPP-RESULT is reported after the last frame of the exchange"""
    check_dpp_capab(dev[0])
    check_dpp_capab(dev[1])

    conf_id = dev[1].dpp_configurator_add()
    id0 = dev[0].dpp_bootstrap_gen(chan="81/1", mac=True)
    uri0 = dev[0].request("DPP_BOOTSTRAP_GET_URI %d" % id0)

    dev[0].dpp_listen(2412)
    dev[1].dpp_auth_init(uri=uri0, configurator=conf_id, conf="sta-dpp")
    wait_auth_success(dev[0], dev[1], configurator=dev[1], enrollee=dev[0],
                      stop_responder=True)

    expect_dpp_result(dev[0], result="success", role="enrollee", timeout=10)
    ev = dev[0].wait_event(["DPP-TX ", "DPP-TX-STATUS"], timeout=2)
    if ev is not None:
        raise Exception("DPP frame reported after the session outcome: " + ev)

def test_dpp_result_auth_role_mismatch(dev, apdev):
    """DPP-RESULT reason when both sides insist on the same role"""
    id1 = run_init_incompatible_roles(dev, role="configurator")
    dev[1].dpp_auth_init(peer=id1, role="configurator")
    ev = dev[1].wait_event(["DPP-NOT-COMPATIBLE"], timeout=5)
    if ev is None:
        raise Exception("DPP-NOT-COMPATIBLE event on initiator timed out")
    res = expect_dpp_result(dev[1], method="qr-code", role="configurator",
                            timeout=5)
    if res.get('result') != "auth-role-mismatch":
        raise Exception("Unexpected result: " + str(res.get('result')))

def test_dpp_result_conf_rejected(dev, apdev):
    """DPP-RESULT reasons when the enrollee rejects its configuration"""
    check_dpp_capab(dev[0])
    check_dpp_capab(dev[1])
    dev[0].set("dpp_test", "91")
    conf_id = dev[1].dpp_configurator_add()
    id0 = dev[0].dpp_bootstrap_gen(chan="81/1", mac=True)
    uri0 = dev[0].request("DPP_BOOTSTRAP_GET_URI %d" % id0)

    dev[0].dpp_listen(2412)
    dev[1].dpp_auth_init(uri=uri0, configurator=conf_id, conf="sta-dpp")
    wait_auth_success(dev[0], dev[1], configurator=dev[1], enrollee=dev[0],
                      allow_enrollee_failure=True,
                      allow_configurator_failure=True)

    res = expect_dpp_result(dev[0], role="enrollee", timeout=10)
    if res.get('result') != "conf-status-error":
        raise Exception("Unexpected enrollee result: " + str(res.get('result')))
    res = expect_dpp_result(dev[1], role="configurator", timeout=10)
    if res.get('result') != "conf-rejected":
        raise Exception("Unexpected configurator result: " +
                        str(res.get('result')))

def test_dpp_result_conf_timeout(dev, apdev):
    """DPP-RESULT reason when the enrollee never sends a Configuration Request"""
    check_dpp_capab(dev[0])
    hapd = hostapd.add_ap(apdev[0], {"ssid": "unconfigured"})
    check_dpp_capab(hapd)

    conf_id = hapd.dpp_configurator_add()
    # dpp_test=89 (STOP_AT_AUTH_CONF) makes the enrollee stop right after
    # authentication completes, so it never sends a Configuration Request.
    dev[0].set("dpp_test", "89")
    id0 = dev[0].dpp_bootstrap_gen(chan="81/1", mac=True)
    uri0 = dev[0].request("DPP_BOOTSTRAP_GET_URI %d" % id0)
    dev[0].dpp_listen(2412)

    hapd.dpp_auth_init(uri=uri0, role="configurator", configurator=conf_id,
                       conf="sta-dpp")
    ev = hapd.wait_event(["DPP-AUTH-SUCCESS"], timeout=10)
    if ev is None:
        raise Exception("DPP authentication did not succeed")
    res = expect_dpp_result(hapd, method="qr-code", role="configurator",
                            timeout=11)
    if res.get('result') != "conf-timeout":
        raise Exception("Unexpected result: " + str(res.get('result')))

def test_dpp_result_conf_result_timeout(dev, apdev):
    """DPP-RESULT reason when the Configuration Result frame never arrives"""
    # Step the exchange through by hand and simply never deliver the
    # enrollee's final Configuration Result frame, so that the configurator's
    # 2s wait for it times out.
    check_dpp_capab(dev[0], min_ver=2)
    check_dpp_capab(dev[1], min_ver=2)

    id0 = dev[0].dpp_bootstrap_gen(chan="81/1", mac=True)
    uri0 = dev[0].request("DPP_BOOTSTRAP_GET_URI %d" % id0)

    conf = '{"wi-fi_tech":"infra", "discovery":{"ssid":"test"},"cred":{"akm":"psk","pass":"secret passphrase"}}'
    dev[0].set("dpp_config_obj_override", conf)
    dev[0].set("ext_mgmt_frame_handling", "1")
    dev[0].dpp_listen(2412)
    dev[1].dpp_auth_init(uri=uri0, role="enrollee")

    # DPP Authentication Request
    rx_process_frame(dev[0])
    # DPP Authentication Confirmation
    rx_process_frame(dev[0])
    wait_auth_success(dev[0], dev[1])

    # DPP Configuration Request (GAS Initial Request frame)
    rx_process_frame(dev[0])

    ev = dev[1].wait_event(["DPP-CONF-RECEIVED", "DPP-CONF-FAILED"],
                          timeout=5)
    if ev is None:
        raise Exception("DPP configuration not completed (Enrollee)")
    if "DPP-CONF-FAILED" in ev:
        raise Exception("Configuration unexpectedly failed on enrollee")

    # dev[1]'s Configuration Result frame is left sitting undelivered at
    # dev[0] (never released via MGMT_RX_PROCESS).
    res = expect_dpp_result(dev[0], method="qr-code", role="configurator",
                            timeout=5)
    if res.get('result') != "conf-result-timeout":
        raise Exception("Unexpected result: " + str(res.get('result')))
    dev[0].set("ext_mgmt_frame_handling", "0")

def test_dpp_result_could_not_connect(dev, apdev):
    """DPP-RESULT reason when the enrollee cannot join the configured network"""
    # A Connector with a mismatching groupId is accepted by the enrollee but
    # rejected by the AP; the DPP2 Connection Status Result reports this back
    # to the configurator.
    try:
        run_dpp_conn_status(dev, apdev, result=8)
        res = expect_dpp_result(dev[1], method="qr-code", role="configurator",
                                timeout=5)
        if res.get('result') != "could-not-connect":
            raise Exception("Unexpected result: " + str(res.get('result')))
    finally:
        dev[0].set("dpp_config_processing", "0", allow_fail=True)

def test_dpp_result_pkex_no_response(dev, apdev):
    """DPP-RESULT reason when no PKEX response arrives"""
    # ver=1 forces PKEXv1 and skips the v2 exchange entirely: a v2 attempt
    # that exhausts its retries on every frequency the AP supports falls
    # back to v1 (see hostapd_dpp_pkex_retry_timeout()), which reports its
    # own replaced-by-pkex for the displaced v2 session first -- a real,
    # separate outcome, not what this test is after.
    hapd = hostapd.add_ap(apdev[0], {"ssid": "unconfigured", "channel": "6"})
    check_dpp_capab(hapd)

    hapd.dpp_pkex_init(identifier="test", code="secret", role="enrollee",
                       ver=1)
    res = expect_dpp_result(hapd, method="pkex", timeout=30)
    if res.get('result') != "pkex-no-response":
        raise Exception("Unexpected result: " + str(res.get('result')))

def test_dpp_result_replaced_by_pkex(dev, apdev):
    """DPP-RESULT result=replaced-by-pkex when a PKEX exchange is restarted"""
    check_dpp_capab(dev[0])
    dev[0].dpp_pkex_init(identifier="id1", code="secret1", role="enrollee")
    dev[0].dpp_pkex_init(identifier="id2", code="secret2", role="enrollee")
    res = expect_dpp_result(dev[0], method="pkex", timeout=10)
    if res.get('result') != "replaced-by-pkex":
        raise Exception("Unexpected result: " + str(res.get('result')))

def test_dpp_result_replaced_by_push_button(dev, apdev):
    """DPP-RESULT result=replaced-by-push-button when push button is restarted"""
    check_dpp_capab(dev[0], min_ver=3)
    if "OK" not in dev[0].request("DPP_PUSH_BUTTON"):
        raise Exception("Failed to press push button on the station")
    if "OK" not in dev[0].request("DPP_PUSH_BUTTON"):
        raise Exception("Failed to press push button on the station a second time")
    res = expect_dpp_result(dev[0], method="push-button", timeout=10)
    if res.get('result') != "replaced-by-push-button":
        raise Exception("Unexpected result: " + str(res.get('result')))

def test_dpp_result_pkex_code_removed(dev, apdev):
    """DPP-RESULT result=pkex-code-removed when the PKEX code is withdrawn"""
    check_dpp_capab(dev[0])
    dev[0].dpp_pkex_init(identifier="test", code="secret", role="enrollee")
    if "OK" not in dev[0].request("DPP_PKEX_REMOVE *"):
        raise Exception("Failed to remove PKEX code")
    res = expect_dpp_result(dev[0], method="pkex", timeout=10)
    if res.get('result') != "pkex-code-removed":
        raise Exception("Unexpected result: " + str(res.get('result')))
