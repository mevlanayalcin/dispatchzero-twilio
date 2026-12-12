"""Issue one-use, locally signed setup frames for offline relay tests."""
import time

from twilio.request_validator import RequestValidator

from app.security import hash_token, mint_ws_setup_token


def socket_headers(cfg):
    signature = RequestValidator(cfg.twilio_auth_token).compute_signature(cfg.ws_url, {})
    return {"X-Twilio-Signature": signature}


def grant(cfg, db, sid, caller, destination="", direction="inbound"):
    assert cfg.require_twilio_signature and cfg.twilio_auth_token
    expiry = int(time.time()) + 300
    token = mint_ws_setup_token(cfg.twilio_auth_token, sid, expiry)
    db.store_twiml_handshake(sid, caller, destination or cfg.twilio_phone_number, direction, "TN-Validation-Passed-A",
                             hash_token(token), expiry, account_sid=cfg.twilio_account_sid)
    return {"wsToken": token}
