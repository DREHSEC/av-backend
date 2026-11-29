"""Helpers shared by unit and integration tests."""
import io

import pyzipper

# The standard (harmless) EICAR antivirus test string, split so this source
# file does not itself trip on-access scanners.
EICAR = (b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
         b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")


def make_zip(items, password=None, aes=True) -> bytes:
    """Build a ZIP in memory from [(name, bytes), ...].

    password=None -> unencrypted. aes=True -> AES-256, like the frontend.
    """
    buf = io.BytesIO()
    kwargs = {}
    if password is not None and aes:
        kwargs["encryption"] = pyzipper.WZ_AES
    with pyzipper.AESZipFile(buf, "w", compression=pyzipper.ZIP_DEFLATED, **kwargs) as z:
        if password is not None:
            z.setpassword(password.encode() if isinstance(password, str) else password)
        for name, data in items:
            z.writestr(name, data)
    return buf.getvalue()
