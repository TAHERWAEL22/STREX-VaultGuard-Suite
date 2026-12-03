from collections import Counter


ENGLISH_FREQ = [8.2, 1.5, 2.8, 4.3, 12.7, 2.2, 2.0, 6.1, 7.0, 0.15, 0.77, 4.0, 2.4,
                6.7, 7.5, 1.9, 0.095, 6.0, 6.3, 9.1, 2.8, 0.98, 2.4, 0.15, 2.0, 0.074]


def _is_letter(ch):
    return ch.isascii() and ch.isalpha()


def caesar(text, shift):
    result = []
    for ch in text:
        if _is_letter(ch):
            base = ord("A") if ch.isupper() else ord("a")
            result.append(chr((ord(ch) - base + shift) % 26 + base))
        else:
            result.append(ch)
    return "".join(result)


def caesar_encrypt(text, shift):
    return caesar(text, shift)


def caesar_decrypt(text, shift):
    return caesar(text, -shift)


def caesar_brute_force(ciphertext):
    """يجرّب كل المفاتيح الممكنة (25 مفتاح فقط)."""
    return [(k, caesar_decrypt(ciphertext, k)) for k in range(1, 26)]


def caesar_break_frequency(ciphertext):
    """يكسر Caesar بتحليل التكرار: يختار الإزاحة اللي تخلي توزيع الحروف أقرب للإنجليزي."""
    letters = [c.upper() for c in ciphertext if _is_letter(c)]
    if not letters:
        raise ValueError("Text has no letters.")
    best_shift, best_score = 0, float("inf")
    for shift in range(26):
        counts = Counter(caesar_decrypt(c, shift).upper() for c in letters)
        score = 0.0
        for i, letter in enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZ"):
            expected = ENGLISH_FREQ[i] / 100 * len(letters)
            score += (counts.get(letter, 0) - expected) ** 2 / expected
        if score < best_score:
            best_shift, best_score = shift, score
    return best_shift, caesar_decrypt(ciphertext, best_shift)


def vigenere(text, key, decrypt=False):
    shifts = [ord(c.upper()) - 65 for c in key if _is_letter(c)]
    if not shifts:
        raise ValueError("Key must contain at least one letter.")
    result = []
    i = 0
    for ch in text:
        if _is_letter(ch):
            base = ord("A") if ch.isupper() else ord("a")
            s = shifts[i % len(shifts)]
            if decrypt:
                s = -s
            result.append(chr((ord(ch) - base + s) % 26 + base))
            i += 1
        else:
            result.append(ch)
    return "".join(result)
def _letters_only(text):
    return [c.upper() for c in text if _is_letter(c)]


def index_of_coincidence(letters):
    n = len(letters)
    if n < 2:
        return 0.0
    counts = Counter(letters)
    return sum(v * (v - 1) for v in counts.values()) / (n * (n - 1))


def kasiski_factors(ciphertext, seq_len=3, max_key=12):
    """يعدّ العوامل المشتركة لمسافات التكرارات: العامل الأكثر ظهوراً يرجّح طول المفتاح."""
    letters = "".join(_letters_only(ciphertext))
    positions = {}
    for i in range(len(letters) - seq_len + 1):
        positions.setdefault(letters[i:i + seq_len], []).append(i)
    factors = Counter()
    for pos in positions.values():
        for a, b in zip(pos, pos[1:]):
            for f in range(2, max_key + 1):
                if (b - a) % f == 0:
                    factors[f] += 1
    return factors


def guess_key_length(ciphertext, max_key=12):
    """يرجّع (الطول المرجّح، قائمة متوسط IC لكل طول)."""
    letters = _letters_only(ciphertext)
    scores = []
    for length in range(1, max_key + 1):
        columns = [letters[i::length] for i in range(length)]
        avg = sum(index_of_coincidence(c) for c in columns) / length
        scores.append((length, avg))
    for length, avg in scores:          # أصغر طول متوسط IC بتاعه قريب من الإنجليزي
        if avg >= 0.058:
            return length, scores
    return max(scores, key=lambda s: s[1])[0], scores


def break_vigenere(ciphertext, max_key=12):
    """يكسر Vigenère من غير ما يعرف المفتاح."""
    letters = _letters_only(ciphertext)
    if len(letters) < 40:
        raise ValueError("Text too short: Vigenère breaking needs at least ~40 letters "
                         "(100+ is much better).")
    length, scores = guess_key_length(ciphertext, max_key)
    key = ""
    for i in range(length):
        column = "".join(letters[i::length])
        shift, _ = caesar_break_frequency(column)
        key += chr(65 + shift)
    plain = vigenere(ciphertext, key, decrypt=True)
    return {
        "key": key,
        "key_length": length,
        "plaintext": plain,
        "ic_scores": scores,
        "kasiski": kasiski_factors(ciphertext, max_key=max_key),
    }