"""固定輸出文字的中／英雙語工具：報告、終端機、日誌與原因字串都寫成「中文 ／ English」。
Bilingual (Traditional Chinese / English) helpers for every fixed output string: reports, console,
logs and reason strings are written as "中文 ／ English".

模型提示詞維持英文：雙語原因要進入提示詞之前先用 `en_only` 取英文半。
Model prompts stay English: use `en_only` before a bilingual reason goes into a prompt.
"""
import re
import threading
from typing import Dict, Optional, Tuple

# 全形斜線（U+FF0F）前後各一個半形空格，與設定檔、CLI --help 的慣例相同
# A full-width slash (U+FF0F) with one ASCII space on each side, the same convention as the config files and CLI --help
SEP = " ／ "

_CJK_RE = re.compile(r"[㐀-䶿一-鿿豈-﫿]")
# 輸出語言設定（"bi" 雙語、"en" 純英文、"zh" 純中文；預設 "bi" 維持既有相容性，#301）
# Output language setting ("bi" bilingual, "en" English only, "zh" Chinese only; default "bi" keeps compatibility, #301)
_OUTPUT_LANG: str = "bi"
_DEFAULTS_LOCK = threading.Lock()
_ZH_TO_EN: Dict[str, str] = {}
_MAX_ZH_CACHE = 4096


class _BiStr(str):
    """保留中／英兩半的字串子類別：即使 `--lang zh` 或 `--lang en` 只顯示單語，`en_only()`／`zh_only()`／
    `key_text()`／`prompt_text()` 仍能精確取得英文半，避免破壞指紋與英文提示詞（#314）。
    A `str` subclass retaining both Chinese and English halves so `en_only()`, `zh_only()`, `key_text()`, and
    `prompt_text()` always resolve the English half accurately even under `--lang zh` or `--lang en` (#314)."""
    __slots__ = ("zh", "en")
    zh: str
    en: str

    def __new__(cls, rendered: str, zh: str, en: str) -> "_BiStr":
        obj = super().__new__(cls, rendered)
        obj.zh = zh
        obj.en = en
        return obj


def set_output_language(lang: str) -> None:
    """設定 `bi()` 的輸出語言（`"bi"`、`"en"` 或 `"zh"`；#301）。
    Sets the output language for `bi()` (`"bi"`, `"en"`, or `"zh"`; #301)."""
    global _OUTPUT_LANG
    if lang not in ("bi", "en", "zh"):
        raise ValueError(f"unsupported output language: {lang!r} (expected 'bi', 'en' or 'zh')")
    _OUTPUT_LANG = lang


def get_output_language() -> str:
    """取得目前的輸出語言（`"bi"`、`"en"` 或 `"zh"`；#301）。
    Returns the current output language (`"bi"`, `"en"`, or `"zh"`; #301)."""
    return _OUTPUT_LANG


def bi(zh: str, en: str) -> str:
    """把中文與英文組成一條雙語輸出字串（依 `--lang` 輸出雙語、純英文或純中文；#301、#314）。
    Joins the Chinese and the English form of one output string (or picks one per `--lang`; #301, #314)."""
    if _OUTPUT_LANG == "en":
        return _BiStr(en, zh, en)
    if _OUTPUT_LANG == "zh":
        with _DEFAULTS_LOCK:
            if zh not in _ZH_TO_EN and len(_ZH_TO_EN) >= _MAX_ZH_CACHE:
                # 滿載時淘汰最舊的一筆（FIFO），避免一次清空全部快取導致長駐工作階段遺失先前翻譯（#343）
                # Evict only the oldest entry (FIFO) when full instead of wiping the whole cache (#343)
                _ZH_TO_EN.pop(next(iter(_ZH_TO_EN)), None)
            _ZH_TO_EN[zh] = en
        return _BiStr(zh, zh, en)
    return _BiStr(f"{zh}{SEP}{en}", zh, en)


def _bilingual_split(text: str) -> Optional[Tuple[str, str]]:
    """`bi()` 產生的字串在最後一個分隔符處切成（中文半, 英文半）；否則為 None。

    只有分隔符前面含中日韓表意文字、後面不含時才算 `bi()` 的產物：模型自己寫的中文描述
    可能剛好含有「 ／ 」，切開它會把描述截斷成最後一小段。
    (Chinese half, English half) of a `bi()` string, split at the last separator; else None.

    Only text with CJK before the separator and none after it counts as `bi()` output: a model's own
    Chinese description may happen to contain " ／ ", and splitting it would truncate the description
    to its last fragment.
    """
    if isinstance(text, _BiStr):
        return text.zh, text.en
    head, sep, tail = (text or "").rpartition(SEP)
    if sep and _CJK_RE.search(head) and not _CJK_RE.search(tail):
        return head, tail
    return None


def localize(text: str) -> str:
    """將既有的雙語字串或 `_BiStr` 依目前的輸出語言重新呈現（#314）。
    Re-renders an existing bilingual string or `_BiStr` according to the current output language (#314)."""
    parts = _bilingual_split(text)
    if parts is None:
        return text
    zh, en = parts
    if _OUTPUT_LANG == "en":
        return _BiStr(en, zh, en)
    if _OUTPUT_LANG == "zh":
        return _BiStr(zh, zh, en)
    return _BiStr(f"{zh}{SEP}{en}", zh, en)


def en_only(text: str) -> str:
    """取雙語字串的英文半（最後一個分隔符之後）；不是 `bi()` 產生的字串就原樣回傳。
    The English half of a bilingual string (after the last separator); text not produced by `bi()` is unchanged."""
    parts = _bilingual_split(text)
    if parts is not None:
        return parts[1]
    if _OUTPUT_LANG == "zh" and text:
        with _DEFAULTS_LOCK:
            mapped = _ZH_TO_EN.get(text)
        if mapped is not None:
            return mapped
    return text


# harness 替真實模型漏寫的欄位補上的雙語預設值（見 default_text）：它們和模擬引擎的欄位一樣是 bi() 產生的，送進提示詞時
# 只送英文半
# The bilingual defaults the harness fills in for fields a real model left out (see default_text): like the
# simulation engine's fields they are bi() output, and only their English half goes into a prompt
_HARNESS_DEFAULTS: set = set()


def default_text(zh: str, en: str) -> str:
    """bi(zh, en)，並登記成 harness 的預設值：prompt_text 會只送它的英文半，即使它填在真實模型的項目裡。
    bi(zh, en), registered as a harness default: prompt_text sends only its English half, even inside a live model's
    item."""
    text = bi(zh, en)
    with _DEFAULTS_LOCK:
        _HARNESS_DEFAULTS.add(text)
    return text


def prompt_text(text: str, simulated: bool) -> str:
    """模型項目的欄位要放進提示詞時的樣子：模擬引擎寫的欄位與 harness 的預設值（default_text）是 bi() 產生的，只送英文半；
    真實模型寫的文字原樣保留。真實模型可以自己寫出「中文 ／ English」的形狀，en_only 會只留下最後那段英文，把前面的內容
    藏起來不給驗證者或測試產生器看到。
    A model item's field as it goes into a prompt: fields the simulation engine wrote and harness defaults
    (default_text) are bi() output and send their English half only; text a real model wrote is kept as is. A real
    model can write the "中文 ／ English" shape itself, and en_only would keep only the last English part, hiding the
    rest from the verifier or the test generator."""
    with _DEFAULTS_LOCK:
        is_default = text in _HARNESS_DEFAULTS
    return en_only(text) if simulated or is_default else (text or "")


def zh_only(text: str) -> str:
    """取雙語字串的中文半（最後一個分隔符之前）；不是 `bi()` 產生的字串就原樣回傳。
    The Chinese half of a bilingual string (before the last separator); text not produced by `bi()` is unchanged."""
    parts = _bilingual_split(text)
    return parts[0] if parts else text


def has_cjk(text: str) -> bool:
    """文字是否含有中日韓表意文字（供測試檢查雙語與提示詞純英文）。
    Whether the text contains CJK ideographs (tests use it to check bilingual output and English-only prompts)."""
    return bool(_CJK_RE.search(text or ""))
