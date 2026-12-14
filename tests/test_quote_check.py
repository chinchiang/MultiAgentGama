"""引文檢查（#431，docs/adr/0003）：一張 hardening 票的引文要在空白正規化後逐字出現在它聲稱的出處裡，至少 20 個
非空白字元，而且出處必須是允許的檔案（目標的程式碼檔或操作者指定、存在的宣告文件）。
The quote check (#431, docs/adr/0003): a hardening vote's quote must appear verbatim, after whitespace is normalized,
in the source it claims, with at least 20 non-whitespace characters, and the source must be an allowed file (a target
code file, or a declaration document the operator named that exists)."""
import pytest

from vibeharness.core.quotes import MIN_QUOTE_CHARS, check_quote

_SECURITY = (
    "# Security\n\n"
    "The toolkit trusts the local user who runs it.\n"
    "Files under the repository   are\n\tthe operator's own input, not an attack surface.\n"
)
_SOURCES = {"SECURITY.md": _SECURITY, "src/app.py": "def run():\n    \"\"\"本工具信任執行它的本機使用者，不防同一使用者。\"\"\"\n"}


def test_a_verbatim_quote_from_an_allowed_source_passes():
    result = check_quote("The toolkit trusts the local user who runs it.", "SECURITY.md", _SOURCES)
    assert result.passed and result.reason == ""


def test_whitespace_differences_do_not_matter():
    """換行、tab 與連續空白都正規化成一個空白，兩邊都一樣。
    Newlines, tabs and runs of spaces normalize to one space, on both sides."""
    quote = "Files under the repository are the operator's own input,\n  not an attack surface."
    assert check_quote(quote, "SECURITY.md", _SOURCES).passed


def test_a_paraphrase_fails():
    """不做模糊比對：改寫過的文字不算引文。 ／ No fuzzy matching: reworded text is not a quote."""
    result = check_quote("The toolkit trusts whichever local user runs it.", "SECURITY.md", _SOURCES)
    assert not result.passed and "not found" in result.reason


def test_a_quote_needs_twenty_non_whitespace_characters():
    """20 個非空白字元剛好通過，19 個不過；空白不算數。CJK 字元一個算一個。
    Exactly 20 non-whitespace characters pass and 19 fail; whitespace does not count. A CJK character counts as one."""
    assert MIN_QUOTE_CHARS == 20
    text = "abcdefghij klmnopqrst uvw"
    sources = {"SECURITY.md": text}
    assert check_quote("abcdefghij klmnopqrst", "SECURITY.md", sources).passed
    short = check_quote("bcdefghij klmnopqrst", "SECURITY.md", sources)
    assert not short.passed and "19" in short.reason and "20" in short.reason
    assert check_quote("本工具信任執行它的本機使用者，不防同一使用者。", "src/app.py", _SOURCES).passed
    assert not check_quote("本工具信任執行它的本機使用者", "src/app.py", _SOURCES).passed


@pytest.mark.parametrize("source", ["README.md", "../SECURITY.md", "", "/etc/SECURITY.md"])
def test_a_source_that_is_not_allowed_fails(source):
    """出處不在允許的檔案裡（沒列出、跑出目標、空的、絕對路徑）就不過，即使文字真的存在別處。
    A source outside the allowed files (not listed, leaving the target, empty, absolute) fails, even when the text
    exists elsewhere."""
    result = check_quote("The toolkit trusts the local user who runs it.", source, _SOURCES)
    assert not result.passed and "not an allowed source" in result.reason


def test_the_claimed_source_is_normalized_like_a_relative_path():
    """`./SECURITY.md` 與 `docs\\x.md` 這類寫法正規化後比對。 ／ `./SECURITY.md` and `docs\\x.md` are normalized first."""
    sources = {"docs/x.md": "a quote long enough to count, verbatim."}
    assert check_quote("The toolkit trusts the local user who runs it.", "./SECURITY.md", _SOURCES).passed
    assert check_quote("a quote long enough to count", "docs\\x.md", sources).passed


def test_a_missing_quote_fails():
    result = check_quote("", "SECURITY.md", _SOURCES)
    assert not result.passed and "no quote" in result.reason


def test_the_reason_is_bilingual():
    """原因寫進報告，所以中英都有。 ／ The reason goes into the report, so it holds both languages."""
    reason = check_quote("The toolkit trusts whichever local user runs it.", "SECURITY.md", _SOURCES).reason
    assert "找不到" in reason and "not found" in reason
