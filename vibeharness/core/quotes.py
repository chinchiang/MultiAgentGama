"""強化建議票的引文檢查（#431，docs/adr/0003）：程式確定性地確認一張 hardening 票引用的文字真的寫在它聲稱的出處裡。
出處只能是允許的檔案（目標的程式碼檔，或操作者以 global.trust_boundary_docs 指定、存在的宣告文件），比對完整的檔案；
空白正規化後逐字比對，不做模糊比對，所以模型的轉述不算引文。檢查只證明文字存在，不證明它適用於那個威脅。
The quote check on Hardening votes (#431, docs/adr/0003): deterministically confirms that the text a hardening vote
quotes is really written in the source it claims. The source must be an allowed file (a target code file, or a
declaration document the operator names in global.trust_boundary_docs that exists), and the whole file is compared;
the match is verbatim after whitespace is normalized, never fuzzy, so a model's paraphrase is not a quote. The check
proves the text exists, not that it applies to the threat."""
import re
from dataclasses import dataclass
from typing import Mapping

from vibeharness.core.i18n import bi
from vibeharness.core.settings import normalize_relative_path

# 引文至少要有的非空白字元數 ／ The fewest non-whitespace characters a quote may hold
MIN_QUOTE_CHARS = 20
_WHITESPACE = re.compile(r"\s+")


@dataclass(frozen=True)
class QuoteCheck:
    """一段引文的檢查結果；沒通過時 `reason` 是寫進報告的雙語原因。
    The result of checking one quote; when it fails, `reason` is the bilingual reason the report states."""
    passed: bool
    reason: str = ""


def normalize_whitespace(text: str) -> str:
    """每一段連續空白（含換行、tab）變成一個空白，去掉頭尾。
    Each run of whitespace (newlines and tabs included) becomes one space, and the ends are stripped."""
    return _WHITESPACE.sub(" ", text).strip()


def normalize_source(source: str) -> str:
    """把聲稱的出處正規化成相對路徑的寫法（`\\` 換成 `/`，去掉 `./`）。
    Normalizes a claimed source the way a relative path is written (`\\` becomes `/`, `./` is dropped)."""
    return normalize_relative_path(source) if source.strip() else ""


def check_quote(quote: str, source: str, sources: Mapping[str, str]) -> QuoteCheck:
    """`quote` 在空白正規化後逐字出現在 `sources[source]`（允許的相對路徑 -> 完整檔案內容）裡，且至少有 MIN_QUOTE_CHARS
    個非空白字元。
    `quote` appears verbatim, after whitespace is normalized, in `sources[source]` (allowed relative path -> the whole
    file's text), and holds at least MIN_QUOTE_CHARS non-whitespace characters."""
    text = normalize_whitespace(quote)
    if not text:
        return QuoteCheck(False, bi("票沒有附引文", "the vote gives no quote"))
    count = len(text.replace(" ", ""))
    if count < MIN_QUOTE_CHARS:
        return QuoteCheck(False, bi(f"引文只有 {count} 個非空白字元，至少要 {MIN_QUOTE_CHARS} 個",
                                    f"the quote has {count} non-whitespace characters, {MIN_QUOTE_CHARS} needed"))
    path = normalize_source(source)
    if path not in sources:
        return QuoteCheck(False, bi(f"{source!r} 不是允許的出處（目標的程式碼檔或存在的宣告文件）",
                                    f"{source!r} is not an allowed source (a target code file or an existing "
                                    "declaration document)"))
    if text not in normalize_whitespace(sources[path]):
        return QuoteCheck(False, bi(f"在 {path} 裡找不到這段引文", f"the quote is not found in {path}"))
    return QuoteCheck(True)
