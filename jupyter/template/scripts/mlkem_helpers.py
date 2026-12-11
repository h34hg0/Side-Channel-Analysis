# -*- coding: utf-8 -*-
"""Self-contained ML-KEM-768 (PQClean clean) helpers for A(basemul)/B(poly_frommsg) re-verification.
Extracted from analysis/01-A-ntt-montgomery-model.ipynb, cpa/06-cca-fusion-negative-result.ipynb,
capture/02-B-cfrommsg-singlekey-profile.ipynb. No scratch-file dependencies.

함수 이름을 읽기 쉽게 정리한 버전. 기존 이름(mrv, cen, i16 등)으로 부르던 코드가
깨지지 않도록 파일 맨 아래에 '구버전 이름 = 새 이름' 형태의 별칭(alias)도 남겨둠.
"""
import copy
import numpy as np

# ---- ML-KEM / Kyber 공개 파라미터 ----
Q, QINV, N, K = 3329, -3327, 256, 3
# Q      : 모듈러스 (법). 모든 다항식 계수는 mod Q(=3329)에서 계산됨
# QINV   : Q의 모듈러 역원 (몽고메리 축소에서 사용, 2^16 기준)
# N      : 다항식 하나의 계수 개수 (256차 다항식)
# K      : 모듈 랭크 (ML-KEM-768 기준 비밀/공개 벡터의 다항식 개수 = 3)
ZETAS = [-1044,-758,-359,-1517,1493,1422,287,202,-171,622,1577,182,962,-1202,-1474,1468,
         573,-1325,264,383,-829,1458,-1602,-130,-681,1017,732,608,-1542,411,-205,-1571,
         1223,652,-552,1015,-1293,1491,-282,-1544,516,-8,-320,-666,-1618,-1162,126,1469,
         -853,-90,-271,830,107,-1421,-247,-951,-398,961,-1508,-725,448,-1065,677,-1275,
         -1103,430,555,843,-1251,871,1550,105,422,587,177,-235,-291,-460,1574,1653,
         -246,778,1159,-147,-777,1483,-602,1119,-1590,644,-872,349,418,329,-156,-75,
         817,1097,603,610,1322,-1285,-1465,384,-1215,-136,1218,-1335,-874,220,-1187,-1659,
         -1185,-1530,-1278,794,-1510,-854,-870,478,-108,-308,996,991,958,-1460,1522,1628]
# ZETAS  : NTT(수론적 변환)에서 쓰는 "회전 인자"(twiddle factor) 128개. 스펙에 정해진 고정값
assert len(ZETAS) == 128
HW16_TABLE = np.array([bin(v).count("1") for v in range(1 << 16)], dtype=np.uint8)
# HW16_TABLE : 0~65535 각 16비트 값의 해밍 웨이트(1인 비트 개수)를 미리 계산해둔 룩업 테이블
#              사이드채널 누설 모델(전력/EM 소비는 비트가 많이 설 수록 커진다고 가정)에 사용


def to_signed16(x):
    """정수를 16비트 '부호 있는' 정수로 wrap-around (C의 int16_t 캐스팅과 동일)."""
    x = int(x) & 0xFFFF
    return x - 0x10000 if x >= 0x8000 else x


def montgomery_reduce(a):
    """몽고메리 축소: a * R^-1 mod Q 를 나눗셈 없이 빠르게 계산 (R=2^16)."""
    t = to_signed16(to_signed16(a) * QINV)
    return to_signed16((int(a) - t * Q) >> 16)


def barrett_reduce(a):
    """바렛 축소: a mod Q 를 나눗셈 없이 근사 계산해서 구함 (값 범위를 Q 근처로 좁힘)."""
    a = to_signed16(a)
    v = ((1 << 26) + Q // 2) // Q
    t = to_signed16(((v * a + (1 << 25)) >> 26) * Q)
    return to_signed16(a - t)


def field_mul_mont(a, b):
    """두 값을 곱한 뒤 몽고메리 축소까지 적용 (NTT 도메인에서의 '진짜' 곱셈에 해당)."""
    return montgomery_reduce(int(a) * int(b))


def montgomery_reduce_vec(x):
    """montgomery_reduce의 벡터(배열) 버전 - numpy 배열 전체에 한 번에 적용."""
    x = np.asarray(x).astype(np.int64)
    lo = x.astype(np.int16)
    t = (lo.astype(np.int32) * QINV).astype(np.int16)
    return ((x - t.astype(np.int64) * Q) >> 16).astype(np.int16)


def centered_mod(c):
    """c mod Q를 [-Q/2, Q/2] 범위의 '중심값(centered representative)'으로 변환."""
    c %= Q
    return c - Q if c > Q // 2 else c


def ntt(r):
    """NTT(Number Theoretic Transform): 다항식을 '평가(evaluation) 도메인'으로 변환.
    일반 곱셈(합성곱)을 빠른 점별(point-wise) 곱셈으로 바꾸기 위한 전처리 단계.
    ML-KEM은 '불완전(incomplete) NTT'라서 256차 다항식이 완전히 1차항까지 쪼개지지 않고
    128개의 2차 인수(아래 paired_coeff_index로 짝이 정해지는 (2i, 2i+1) 쌍) 단위로 멈춤 —
    그래서 최종 곱셈은 basemul(2x2 다항식 곱)로 마무리된다."""
    r = [to_signed16(x) for x in r]
    k = 1
    L = 128
    while L >= 2:
        s = 0
        while s < 256:
            z = ZETAS[k]
            k += 1
            for j in range(s, s + L):
                t = field_mul_mont(z, r[j + L])
                r[j + L] = to_signed16(r[j] - t)
                r[j] = to_signed16(r[j] + t)
            s += 2 * L
        L >>= 1
    return r


def decode_poly_from_bytes(a):
    """12비트씩 패킹된 바이트열(ByteDecode12)을 다항식 계수(256개, 0~4095) 리스트로 복원.
    압축이 아니라 '꽉 채운 그대로' 저장하는 방식 — 손실 없음.
    (비밀키 dk에 저장된 ŝ 다항식을 풀어낼 때 사용)"""
    r = [0] * N
    for i in range(N // 2):
        r[2 * i] = ((a[3 * i] >> 0) | (a[3 * i + 1] << 8)) & 0xFFF
        r[2 * i + 1] = ((a[3 * i + 1] >> 4) | (a[3 * i + 2] << 4)) & 0xFFF
    return r


def decompress_poly_10bit(a):
    """10비트 압축(du=10)된 공개 벡터 u를 원래 크기(0~Q-1)의 계수 256개로 압축 해제(decompress).
    압축은 손실이 있는 변환이라 원본과 완전히 같지는 않음."""
    r = [0] * N
    p = 0
    for j in range(N // 4):
        t = (
            (a[p] | a[p + 1] << 8),
            (a[p + 1] >> 2 | a[p + 2] << 6),
            (a[p + 2] >> 4 | a[p + 3] << 4),
            (a[p + 3] >> 6 | a[p + 4] << 2),
        )
        p += 5
        for kk in range(4):
            r[4 * j + kk] = ((t[kk] & 0x3FF) * Q + 512) >> 10
    return r


def compute_public_ntt_from_ciphertext(ct):
    """암호문 ct에서 공개쪽 값 b̂(b-hat) = NTT(압축해제(u)) 를 계산.
    공격자가 이미 알고 있는 값(known value) - K개(=3)의 다항식 리스트로 반환."""
    return [
        [barrett_reduce(x) for x in ntt(decompress_poly_10bit(ct[320 * i:320 * (i + 1)]))]
        for i in range(K)
    ]


def compute_secret_ntt_from_decap_key(dk):
    """복호화 키 dk에서 비밀쪽 값 ŝ(s-hat, NTT 도메인의 비밀키)를 K개의 다항식으로 복원."""
    return [decode_poly_from_bytes(dk[384 * i:384 * (i + 1)]) for i in range(K)]


def hamming_weight_leakage_model(secret_guess, public_ntt_column, guesses=None):
    """사이드채널 누설 모델 A: HW16(mont(ŝ * b̂)).
    secret_guess: 비밀계수 후보값(스칼라 또는 후보 배열, 길이 G)
    public_ntt_column : 해당 좌표와 '짝지어진' 공개값 b̂ 열 (paired_coeff_index로 고른 인덱스,
                         트레이스 개수만큼, 길이 NT) — 좌표 자신의 b̂가 아닐 수 있음에 주의
    반환값: (G, NT) 모양의 예상 해밍웨이트 배열 - 실제 누설(파워/EM)과 비교해서 비밀값을 추정"""
    g = np.atleast_1d(np.asarray(secret_guess, dtype=np.int64))
    b = np.asarray(public_ntt_column, dtype=np.int64)
    return HW16_TABLE[montgomery_reduce_vec(g[:, None] * b[None, :]).astype(np.uint16)].astype(np.float64)


def paired_coeff_index(coeff_index):
    """basemul의 2x2 곱셈에서 좌표 coeff_index와 짝지어 곱해지는 b̂ 인덱스를 반환.
    짝수 좌표 j=2i 는 '반대쪽(2i+1)'과 곱해지고(a0·b1/a1·b0 항), 홀수 좌표는 자기 자신(j)과
    곱해진다(a1·b1 항) — 그래서 짝수는 +1된 인덱스, 홀수는 그대로 반환.
    (06번 분석 노트북에서 쓰인 모델)"""
    return coeff_index if coeff_index % 2 == 1 else coeff_index + 1


# ---- B (poly_frommsg sparse CCA), from capture/02 ----
def pack_values_as_bytes(values, bits):
    """정수 리스트(values)를 bits비트씩 묶어서 리틀엔디안 바이트열로 압축 패킹."""
    packed = sum(int(v) << (bits * k) for k, v in enumerate(values))
    return packed.to_bytes(32 * bits, "little")


def build_single_coeff_ciphertext(u_code, v_code, active_vector=0):
    """공격용으로 쓰는 '희소(sparse) CCA 암호문' 생성: active_vector의 0번 계수만 u_code로
    채우고 나머지는 0, v는 모든 계수를 v_code로 고정. 한 계수씩만 바꿔가며 누설을 관찰하기 위함."""
    u_values = [0] * (3 * 256)
    u_values[active_vector * 256] = int(u_code)
    enc_u = b"".join(pack_values_as_bytes(u_values[k * 256:(k + 1) * 256], 10) for k in range(3))
    return enc_u + pack_values_as_bytes([int(v_code)] * 256, 4)


def secret_coeff_labels(KEM, dk_bytes, active_vector=0):
    """실제 라이브러리(KEM)로 dk를 디코드해서, 정답 비교용 비밀계수 레이블을 뽑음.
    주의: 반환값은 ŝ(NTT 도메인)가 아니라 원 도메인 s의 centered 값(from_ntt() 적용 후)."""
    secret_ntt = KEM.M.decode_vector(dk_bytes[:3 * 384], 3, 12, is_ntt=True)
    s = copy.deepcopy(secret_ntt).from_ntt()
    return np.array([centered_mod(c) for c in s[active_vector, 0].coeffs], dtype=np.int8)


def decrypted_message_bits(KEM, dk_bytes, ct_bytes):
    """실제 라이브러리로 dk/ct를 복호화해서 평문 메시지의 비트 256개(0/1)를 반환 (정답 레이블용)."""
    msg = KEM._k_pke_decrypt(dk_bytes[:3 * 384], ct_bytes)
    return np.array([(msg[i // 8] >> (i % 8)) & 1 for i in range(256)], dtype=np.uint8)


# ---- 구버전 이름 호환용 별칭 (예전 이름으로 부르는 코드도 그대로 동작하도록 유지) ----
i16 = to_signed16
fqmul = field_mul_mont
mrv = montgomery_reduce_vec
cen = centered_mod
poly_frombytes = decode_poly_from_bytes
polyvec_decompress_vec = decompress_poly_10bit
bhat_from_ct = compute_public_ntt_from_ciphertext
shat_from_dk = compute_secret_ntt_from_decap_key
a_hw_model = hamming_weight_leakage_model
bi_for_coeff = paired_coeff_index
pack_codes = pack_values_as_bytes
make_sparse_cca_ciphertext = build_single_coeff_ciphertext
coeff_labels = secret_coeff_labels
message_bits = decrypted_message_bits
