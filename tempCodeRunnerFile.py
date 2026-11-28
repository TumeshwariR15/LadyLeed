def totp_verify(user, code):
    """RFC 6238 code check with +/-30s drift. A used code can't be replayed."""
    now_step = int(time.time() // 30)
    for step in (now_step - 1, now_step, now_step + 1):
        if step > user["totp_last_step"] and hmac.compare_digest(totp_at(user["totp_secret"], step), code.strip()):
            x("UPDATE users SET totp_last_step=%s WHERE id=%s", (step, user["id"]))
            return True
    return False