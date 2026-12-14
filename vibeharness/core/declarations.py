"""宣告的信任邊界（GLOSSARY：Declared trust boundary；#431，docs/adr/0003）：讀進操作者以 global.trust_boundary_docs
指定的宣告文件。內容是目標寫的，所以送進提示時一律包成不可信內容；每份最多 DECLARATION_TOKENS 個 token，引文檢查則比對
完整的檔案。不存在或讀不了的文件略過，截斷的文件記下原本的大小，兩者都寫進報告。
Declared trust boundaries (GLOSSARY: Declared trust boundary; #431, docs/adr/0003): reads the declaration documents
the operator names in global.trust_boundary_docs. The target wrote them, so they always reach prompts as untrusted
content, each capped at DECLARATION_TOKENS tokens, while the quote check compares the whole file. A document that is
missing or unreadable is skipped, and a cut one keeps its original size; the report states both."""
import os
from dataclasses import dataclass, field
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from vibeharness.core.agent_call import Content, Part, Untrusted
from vibeharness.core.codecontext import estimate_tokens, truncate_to_tokens
from vibeharness.core.i18n import bi
from vibeharness.core.models import DeclarationCut, DeclarationReport, DeclarationSkip
from vibeharness.core.untrusted_io import read_untrusted_bytes

# 每份宣告文件送進提示時的 token 上限 ／ The token cap on each declaration document in a prompt
DECLARATION_TOKENS = 4000


@dataclass(frozen=True)
class Declarations:
    """這次執行讀到的宣告文件。`texts` 是相對路徑 -> 完整內容；`skipped` 是 (相對路徑, 雙語原因)；`truncated` 是送進
    提示時被截斷的文件 -> 它原本估計的 token 數。
    The declaration documents this run read. `texts` maps relative path to the whole text; `skipped` holds
    (relative path, bilingual reason); `truncated` maps each document cut in prompts to its original estimated tokens."""
    texts: Mapping[str, str] = field(default_factory=dict)
    skipped: Tuple[Tuple[str, str], ...] = ()
    truncated: Mapping[str, int] = field(default_factory=dict)

    def report(self) -> DeclarationReport:
        """寫進報告的讀取情形。 ／ How the documents were read, for the report."""
        return DeclarationReport(
            read=list(self.texts), skipped=[DeclarationSkip(path=p, reason=r) for p, r in self.skipped],
            truncated=[DeclarationCut(path=p, tokens=n) for p, n in self.truncated.items()],
        )

    def prompt_parts(self) -> List[Part]:
        """給提示用的段落：每份文件一個標題與一段不可信內容（截到 DECLARATION_TOKENS）；沒有文件時是空的。
        The prompt parts: a heading and one untrusted block (cut to DECLARATION_TOKENS) per document; empty when
        there is none."""
        parts: List[Part] = []
        for path, text in self.texts.items():
            parts += [f"Declaration document {path} (the operator named it; the target wrote it):\n",
                      Untrusted(Content.DECLARATION, truncate_to_tokens(text, DECLARATION_TOKENS, marker="\n... (truncated)")),
                      "\n\n"]
        return parts


def load_declarations(root_dir: Optional[str], paths: Sequence[str], max_bytes: int) -> Declarations:
    """讀 `root_dir` 底下的 `paths`（已經正規化、在目標內的相對路徑）。路徑上任何一段是 symlink（目錄也算：目標可以用它
    指到目標外）、不是一般檔案、超過 `max_bytes` 或不存在的略過並記下原因；內容以 UTF-8 解碼，無法解碼的位元組換成替代
    字元。
    Reads `paths` (normalized relative paths inside the target) under `root_dir`. One with a symlink anywhere on its
    path (a directory too: the target could point it outside the target), that is not a regular file, above
    `max_bytes` or missing is skipped with its reason; text decodes as UTF-8, with undecodable bytes replaced."""
    if not root_dir:
        return Declarations()
    texts: Dict[str, str] = {}
    skipped: List[Tuple[str, str]] = []
    truncated: Dict[str, int] = {}
    for path in paths:
        parts = path.split("/")
        if any(os.path.islink(os.path.join(root_dir, *parts[:i])) for i in range(1, len(parts))):
            skipped.append((path, bi("路徑上的目錄是符號連結", "a directory on the path is a symlink")))
            continue
        data, refused, _ = read_untrusted_bytes(os.path.join(root_dir, *parts), max_bytes)
        if data is None:
            skipped.append((path, bi(*refused) if refused else bi("檔案不存在", "the file does not exist")))
            continue
        text = data.decode("utf-8", errors="replace")
        texts[path] = text
        tokens = estimate_tokens(text)
        if tokens > DECLARATION_TOKENS:
            truncated[path] = tokens
    return Declarations(texts=texts, skipped=tuple(skipped), truncated=truncated)
