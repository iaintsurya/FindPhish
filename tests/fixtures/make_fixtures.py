"""Make the QR code pictures used by the tests.

Run from the project root:
    python tests/fixtures/make_fixtures.py
"""
import os

import cv2
import numpy as np
import qrcode

HERE = os.path.dirname(os.path.abspath(__file__))

# A QR code holding a link that looks like a phishing page.
qrcode.make("http://paypal-security.com/verify/login").save(
    os.path.join(HERE, "qr_sample.png"))
print("wrote qr_sample.png")

# A picture that holds no QR code at all.
blank = np.full((200, 200, 3), 255, dtype=np.uint8)
cv2.imwrite(os.path.join(HERE, "not_a_qr.png"), blank)
print("wrote not_a_qr.png")
