"""共用的假金鑰前後兩段：測試在兩段中間插一個不可見字元，檢查遮蔽不會讓後半段留下（#457）。以串接組成，原始碼中不出現
完整權杖，repo 自己的 secret scanning 不會把它當真。不是測試模組（檔名不以 `test_` 開頭）。
The two halves of a shared fake key: tests put an invisible character between them to check that redaction leaves
no second half behind (#457). Built by concatenation so the source never holds a whole token and the repo's own
secret scanning does not take it for a real one. Not a test module (the name does not start with `test_`)."""

SPLIT_KEY_HEAD = "sk-" + "ant-api03-" + "Hd6Jf3Zq7Xw2Lm9Pv4Rt"
SPLIT_KEY_TAIL = "Ks1" + "Qy8Nc5Wb0Ue7Ga4Ti9Ro2Lp6Mx3Sv1Fz8Dk5"
