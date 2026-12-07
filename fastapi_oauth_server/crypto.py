"""Cryptographic primitives: comparison, hashing, random tokens, PKCE, JWT, and JWKS.

HS256 uses only the standard library. RS256 uses `cryptography`, imported lazily so the
package imports without the `rs256` extra installed.
"""

import base64
import hashlib
import hmac
import json
import re
import secrets
from functools import cache
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import ssl

    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

    SigningKey = str | bytes | RSAPrivateKey

HS256 = "HS256"
RS256 = "RS256"
ACCESS_TOKEN_TYP = "at+jwt"
HS256_MIN_KEY_BYTES = 32
RSA_MIN_KEY_BITS = 2048
_RSA_MAX_MODULUS_BITS = 8192
_RSA_MAX_EXPONENT_BITS = 32

_PEM_ARMOR_RE = re.compile(r"-----BEGIN ")
_PEM_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_B64URL_SEGMENT_RE = re.compile(r"[A-Za-z0-9_-]*")
_CODE_CHALLENGE_RE = re.compile(r"[A-Za-z0-9_-]{43}")
_CODE_VERIFIER_RE = re.compile(r"[A-Za-z0-9._~-]{43,128}")


def constant_time_equals(a: str | bytes, b: str | bytes) -> bool:
    """Compare two values in constant time.

    Args:
        a: First value.
        b: Second value. A `str` is compared by its UTF-8 bytes.

    Returns:
        True when both values are equal.
    """
    left = a.encode("utf-8") if isinstance(a, str) else a
    right = b.encode("utf-8") if isinstance(b, str) else b
    return hmac.compare_digest(left, right)


def hash_token(token: str) -> str:
    """Return the lowercase hex SHA-256 of the token's UTF-8 bytes.

    Args:
        token: Token or authorization code to hash.

    Returns:
        64-character lowercase hex digest.
    """
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_token() -> str:
    """Return a random opaque token with 256 bits of entropy (43 URL-safe characters)."""
    return secrets.token_urlsafe(32)


def generate_id() -> str:
    """Return a random identifier with 128 bits of entropy (22 URL-safe characters)."""
    return secrets.token_urlsafe(16)


def is_valid_code_challenge(value: str) -> bool:
    """Return True when the value is a 43-character base64url PKCE S256 challenge."""
    return _CODE_CHALLENGE_RE.fullmatch(value) is not None


def is_valid_code_verifier(value: str) -> bool:
    """Return True when the value is a 43 to 128 character RFC 7636 code verifier."""
    return _CODE_VERIFIER_RE.fullmatch(value) is not None


def verify_pkce_s256(code_verifier: str, code_challenge: str) -> bool:
    """Check a PKCE verifier against its S256 challenge.

    Args:
        code_verifier: Verifier presented at the token endpoint.
        code_challenge: Challenge stored at authorization.

    Returns:
        True when the verifier is well formed and its S256 transform equals the challenge.
    """
    if not is_valid_code_verifier(code_verifier):
        return False
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return constant_time_equals(_b64url_encode(digest), code_challenge)


def key_algorithm(key: "SigningKey") -> str:
    """Return the JWT algorithm the key type selects.

    An `RSAPrivateKey` object or PEM-armored private key text selects RS256; any other
    `str` or `bytes` is an HS256 secret.

    Args:
        key: Configured signing key.

    Returns:
        `"RS256"` or `"HS256"`.
    """
    if not isinstance(key, str | bytes):
        return RS256
    text = key.decode("utf-8", errors="replace") if isinstance(key, bytes) else key
    return RS256 if _PEM_PRIVATE_KEY_RE.match(text.lstrip()) else HS256


class JwkSetError(ValueError):
    """A JWK Set could not be loaded; `kind` is one fixed reason and never document content.

    Attributes:
        kind: `"not a JWK Set"`, `"duplicate kid"`, or `"no usable key"`.
    """

    kind: str

    def __init__(self, kind: str) -> None:
        """Store the fixed failure kind as the message."""
        super().__init__(kind)
        self.kind = kind


class LoadedKey:
    """A signing key parsed once at configuration time.

    A plain immutable class rather than a dataclass, so `dataclasses.asdict` on the
    settings that hold it does not recurse into or copy the key material.

    Attributes:
        algorithm: `"HS256"` or `"RS256"`.
        secret: HS256 secret bytes, None for RS256.
        private_key: RSA private key object, None for HS256 and for a verification-only
            RS256 key loaded from a JWK Set.
        public_key: RSA public key object, None for HS256.
        kid: RFC 7638 thumbprint of the RSA public key, None for HS256.
    """

    __slots__ = ("algorithm", "kid", "private_key", "public_key", "secret")

    algorithm: str
    secret: bytes | None
    private_key: "RSAPrivateKey | None"
    public_key: "RSAPublicKey | None"
    kid: str | None

    def __init__(
        self,
        algorithm: str,
        secret: bytes | None,
        private_key: "RSAPrivateKey | None",
        public_key: "RSAPublicKey | None",
        kid: str | None,
    ) -> None:
        """Store the parsed key parts."""
        object.__setattr__(self, "algorithm", algorithm)
        object.__setattr__(self, "secret", secret)
        object.__setattr__(self, "private_key", private_key)
        object.__setattr__(self, "public_key", public_key)
        object.__setattr__(self, "kid", kid)

    def __setattr__(self, name: str, value: object) -> None:
        """Reject assignment: a loaded key is immutable."""
        raise AttributeError(f"LoadedKey is immutable; cannot set {name!r}")

    def __delattr__(self, name: str) -> None:
        """Reject deletion: a loaded key is immutable."""
        raise AttributeError(f"LoadedKey is immutable; cannot delete {name!r}")

    def __copy__(self) -> "LoadedKey":
        """Return self so a copy never duplicates key material."""
        return self

    def __deepcopy__(self, memo: dict[int, object]) -> "LoadedKey":
        """Return self so a deep copy never duplicates key material."""
        return self

    def __repr__(self) -> str:
        """Return a representation with the algorithm and kid only, never key material."""
        return f"LoadedKey(algorithm={self.algorithm!r}, kid={self.kid!r})"

    @property
    def size(self) -> int:
        """Key size that configuration checks compare against the minimums.

        Secret length in bytes for HS256 (minimum `HS256_MIN_KEY_BYTES`), or modulus
        length in bits for RS256 (minimum `RSA_MIN_KEY_BITS`), including a public-only key.
        """
        if self.private_key is not None:
            return self.private_key.key_size
        if self.public_key is not None:
            return self.public_key.key_size
        return len(self.secret or b"")


def load_signing_key(key: "SigningKey") -> LoadedKey:
    """Parse a configured signing key once so no later call parses a PEM.

    Args:
        key: HS256 secret, or an RSA private key object or PEM text.

    Returns:
        The loaded key, with the RSA public key and RFC 7638 `kid` precomputed for RS256.

    Raises:
        ValueError: If an RS256 key cannot be parsed or is not an RSA private key.
        ImportError: If an RS256 key is given and `cryptography` is not installed.
    """
    algorithm = key_algorithm(key)
    if algorithm == HS256 and isinstance(key, str | bytes):
        if _PEM_ARMOR_RE.match((key.decode("utf-8", errors="replace") if isinstance(key, bytes) else key).lstrip()):
            raise ValueError("signing key is PEM text but not a loadable RSA private key")
        return LoadedKey(algorithm, _secret_bytes(key), None, None, None)
    private_key = _load_private_key(key)
    public_key = private_key.public_key()
    return LoadedKey(algorithm, None, private_key, public_key, _thumbprint(public_key))


def encode_jwt(claims: dict[str, object], key: LoadedKey) -> str:
    """Sign claims as an access-token JWT with the loaded key's algorithm.

    Args:
        claims: Claims to encode, treated as opaque.
        key: Loaded signing key.

    Returns:
        Compact serialized JWT.
    """
    header: dict[str, object] = {"alg": key.algorithm, "typ": ACCESS_TOKEN_TYP}
    if key.kid is not None:
        header["kid"] = key.kid
    signing_input = f"{_json_b64(header)}.{_json_b64(claims)}"
    signature = _sign(signing_input.encode("ascii"), key)
    return f"{signing_input}.{_b64url_encode(signature)}"


def decode_jwt(token: str, key: LoadedKey) -> dict[str, object] | None:
    """Verify an access-token JWT and return its claims.

    Only the algorithm of the loaded key is accepted; `none` and every other
    `alg` are refused, as is any `typ` other than `at+jwt`. This checks the
    signature only; claim validation is the caller's job.

    Args:
        token: Compact serialized JWT.
        key: Loaded key; RS256 verification uses the public half.

    Returns:
        The claims, or None when the token is malformed or fails verification.
    """
    try:
        header_part, payload_part, signature_part = token.split(".")
        header = json.loads(_b64url_decode(header_part))
        if not isinstance(header, dict) or header.get("alg") != key.algorithm or header.get("typ") != ACCESS_TOKEN_TYP:
            return None
        signing_input = f"{header_part}.{payload_part}".encode("ascii")
        if not _signature_valid(signing_input, _b64url_decode(signature_part), key):
            return None
        claims = json.loads(_b64url_decode(payload_part))
    except (ValueError, RecursionError):
        return None
    return claims if isinstance(claims, dict) else None


def build_jwks(key: LoadedKey) -> dict[str, object]:
    """Return the JWK Set publishing the public half of an RS256 key.

    Args:
        key: Loaded RS256 key.

    Returns:
        `{"keys": [jwk]}` where the JWK carries `kty`, `n`, `e`, `kid` (RFC 7638
        thumbprint), `alg`, and `use`.

    Raises:
        ValueError: If the key does not select RS256.
    """
    if key.public_key is None:
        raise ValueError("JWKS requires an RS256 key")
    jwk: dict[str, object] = {**_rsa_members(key.public_key), "kid": key.kid, "alg": RS256, "use": "sig"}
    return {"keys": [jwk]}


def load_jwks(document: object) -> dict[str, LoadedKey]:
    """Parse a JWK Set into RS256 verification-only keys, the inverse of `build_jwks`.

    A JWK is skipped, not rejected, when `kty` is not `RSA`, `alg` is present and not
    `RS256`, `use` is present and not `sig`, `kid` is missing, not a string, or empty,
    `n` or `e` is not canonical base64url, the modulus is under `RSA_MIN_KEY_BITS` or over
    8192 bits, or the exponent is over 32 bits.

    Args:
        document: Decoded JSON document expected to be `{"keys": [...]}`.

    Returns:
        Loaded keys by `kid`, each with `private_key` None.

    Raises:
        JwkSetError: If the document is not a JWK Set (`kind` "not a JWK Set"), two usable
            JWKs share a `kid` ("duplicate kid"), or no JWK is usable ("no usable key").
        ImportError: If `cryptography` is not installed.
    """
    try:
        from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers
    except ImportError as e:
        raise ImportError("RS256 requires the 'rs256' extra: pip install fastapi-oauth-server[rs256]") from e
    if not isinstance(document, dict) or not isinstance(document.get("keys"), list):
        raise JwkSetError("not a JWK Set")
    keys: dict[str, LoadedKey] = {}
    for jwk in document["keys"]:
        parsed = _parse_rsa_jwk(jwk)
        if parsed is None:
            continue
        kid, n, e = parsed
        try:
            public_key = RSAPublicNumbers(e, n).public_key()
        except ValueError:
            continue
        if kid in keys:
            raise JwkSetError("duplicate kid")
        keys[kid] = LoadedKey(RS256, None, None, public_key, kid)
    if not keys:
        raise JwkSetError("no usable key")
    return keys


def unverified_kid(token: str) -> str | None:
    """Return the `kid` from a token's header without verifying anything.

    This only picks which key to verify with; it never trusts the token. The result is
    attacker-controlled until `decode_jwt` verifies the signature.

    Args:
        token: Compact serialized JWT.

    Returns:
        The header `kid`, or None when the token is malformed or `kid` is missing or
        not a string.
    """
    try:
        header_part, _payload_part, _signature_part = token.split(".")
        header = json.loads(_b64url_decode(header_part))
    except (ValueError, RecursionError):
        return None
    if not isinstance(header, dict):
        return None
    kid = header.get("kid")
    return kid if isinstance(kid, str) else None


def _parse_rsa_jwk(jwk: object) -> tuple[str, int, int] | None:
    if not isinstance(jwk, dict) or jwk.get("kty") != "RSA":
        return None
    if jwk.get("alg", RS256) != RS256 or jwk.get("use", "sig") != "sig":
        return None
    kid, n_text, e_text = jwk.get("kid"), jwk.get("n"), jwk.get("e")
    if not isinstance(kid, str) or not kid or not isinstance(n_text, str) or not isinstance(e_text, str):
        return None
    try:
        n = int.from_bytes(_b64url_decode(n_text), "big")
        e = int.from_bytes(_b64url_decode(e_text), "big")
    except ValueError:
        return None
    if (
        n.bit_length() < RSA_MIN_KEY_BITS
        or n.bit_length() > _RSA_MAX_MODULUS_BITS
        or e.bit_length() > _RSA_MAX_EXPONENT_BITS
    ):
        return None
    return kid, n, e


@cache
def tls_context() -> "ssl.SSLContext":
    """Return the TLS context shared by every server-side fetch, built on first use.

    Building one loads the CA bundle, so it is built once instead of per request. It ignores
    proxy and certificate environment variables.
    """
    import httpx  # deferred: the cimd and rs256 extras are optional

    return httpx.create_ssl_context(trust_env=False)


def _secret_bytes(key: str | bytes) -> bytes:
    return key if isinstance(key, bytes) else key.encode("utf-8")


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    if not _B64URL_SEGMENT_RE.fullmatch(data) or len(data) % 4 == 1:
        raise ValueError("invalid base64url segment")
    decoded = base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))
    if _b64url_encode(decoded) != data:
        raise ValueError("non-canonical base64url segment")
    return decoded


def _json_b64(value: dict[str, object]) -> str:
    return _b64url_encode(json.dumps(value, separators=(",", ":")).encode("utf-8"))


def _load_private_key(key: "SigningKey") -> "RSAPrivateKey":
    try:
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
    except ImportError as e:
        raise ImportError("RS256 requires the 'rs256' extra: pip install fastapi-oauth-server[rs256]") from e
    loaded = key
    if isinstance(key, str | bytes):
        pem = key.encode("utf-8") if isinstance(key, str) else key
        try:
            loaded = load_pem_private_key(pem, password=None)
        except (TypeError, UnsupportedAlgorithm) as e:
            raise ValueError("signing key PEM could not be loaded") from e
    if not isinstance(loaded, RSAPrivateKey):
        raise ValueError("RS256 requires an RSA private key")
    return loaded


def _sign(data: bytes, key: LoadedKey) -> bytes:
    if key.private_key is None:
        return hmac.new(key.secret or b"", data, hashlib.sha256).digest()
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    return key.private_key.sign(data, padding.PKCS1v15(), hashes.SHA256())


def _signature_valid(data: bytes, signature: bytes, key: LoadedKey) -> bool:
    if key.public_key is None:
        expected = hmac.new(key.secret or b"", data, hashlib.sha256).digest()
        return constant_time_equals(expected, signature)
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    try:
        key.public_key.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        return False
    return True


def _int_b64(value: int) -> str:
    return _b64url_encode(value.to_bytes((value.bit_length() + 7) // 8, "big"))


def _rsa_members(public_key: "RSAPublicKey") -> dict[str, str]:
    numbers = public_key.public_numbers()
    return {"kty": "RSA", "n": _int_b64(numbers.n), "e": _int_b64(numbers.e)}


def _thumbprint(public_key: "RSAPublicKey") -> str:
    members = _rsa_members(public_key)
    canonical = json.dumps({"e": members["e"], "kty": "RSA", "n": members["n"]}, separators=(",", ":"))
    return _b64url_encode(hashlib.sha256(canonical.encode("utf-8")).digest())
