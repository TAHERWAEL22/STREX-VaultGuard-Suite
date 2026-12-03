from zxcvbn import zxcvbn

def check_password(pw: str):
    r = zxcvbn(pw)
    return (
        r["score"],                                   # 0 (ضعيف جداً) → 4 (قوي)
        r["feedback"]["warning"],
        r["feedback"]["suggestions"],
        r["crack_times_display"]["offline_fast_hashing_1e10_per_second"],
    )