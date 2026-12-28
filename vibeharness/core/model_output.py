"""模型回答的解析與形狀檢查：從模型的原始文字擷取 JSON 物件，並對照代理宣告的 `OutputSchema` 檢查它。

每個代理都宣告它期望的回答形狀（必要的鍵與其型別，或「至少一個」的鍵組），閘道在同一處解析並檢查，不合時以雙語原因重新詢問，
仍不合就記為 `invalid`（證據缺口）。欄位層級的寬容（嚴重度同義詞、字串形式的 index、預設值）仍留在各代理。本模組只有純函式，
不做 I/O、不記錄 log。
Parsing and shape checking of model answers: extracts the JSON object from a model's raw text and checks it against
the `OutputSchema` the agent declared.

Every agent declares the shape of the answer it expects (required keys and their types, or a set of keys of which at
least one must be there); the gateway parses and checks in one place, re-asks with a bilingual reason when it does not
fit, and books it as `invalid` (an evidence gap) when it still does not. Field-level leniency (severity synonyms, an
index given as a string, defaults) stays in the agents. This module is pure functions only: no I/O and no logging."""
import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from vibeharness.core.i18n import bi, en_only, zh_only

REASON_NOT_VALID_JSON = bi("回應不是有效的 JSON", "response is not valid JSON")
# 登記取自回應快取、但已不符合現在形狀的回答時加在原因前面（只出現在 call log 與報告；重新詢問的提示不含它）
# Put before the reason when a cached answer no longer fits the current shape (only in the call log and the reports;
# a re-ask prompt never carries it)
CACHED_ANSWER_PREFIX = bi("回應快取中的回答已不符合預期的形狀", "cached answer no longer matches the expected shape")


VERIFIER_VERDICTS = ("confirm", "reject", "unsure")


def verifier_response_format() -> Dict[str, Any]:
    """白箱驗證的供應商格式。索引與完整性仍由本機驗票。
    Provider format for white-box verification. Local checks still validate indices and completeness."""
    item = {
        "type": "object", "additionalProperties": False, "required": ["index", "verdict", "reason"],
        "properties": {"index": {"type": "integer"}, "verdict": {"type": "string", "enum": list(VERIFIER_VERDICTS)},
                       "reason": {"type": "string"}},
    }
    schema = {"type": "object", "additionalProperties": False, "required": ["verdicts"],
              "properties": {"verdicts": {"type": "array", "items": item}}}
    return {"type": "json_schema", "json_schema": {"name": "verification_votes", "strict": True, "schema": schema}}


@dataclass(frozen=True)
class FieldType:
    """一個欄位的型別規則：`problem(key, value)` 在值不合時回傳雙語原因（指名欄位），合格時為 None。
    The type rule of one field: `problem(key, value)` returns a bilingual reason (naming the field) when the value
    does not fit, None when it does."""
    name: str
    problem: Callable[[str, Any], Optional[str]]
    # 物件清單的可用項目規則（LIST_OF_OBJECTS 才有）：OutputSchema.extract_items 以它擷取並過濾交給 mapper 的 items
    # The usable-item rule of a list of objects (only LIST_OF_OBJECTS has one): OutputSchema.extract_items extracts and
    # filters the items handed to the mapper with it
    usable: Optional[Callable[[Mapping[str, Any]], bool]] = None


def _type_name(value: Any) -> str:
    return "null" if value is None else type(value).__name__


def _scan_object_list(
    value: Any, usable: Callable[[Mapping[str, Any]], bool]
) -> Tuple[List[Mapping[str, Any]], Tuple[int, ...], int]:
    """掃描物件清單：回傳 `(可用的 items, 不是 dict 的項目在清單裡從 1 開始的位置, 不可用 dict 的個數)`。
    `value` 不是清單時當作空清單。
    Scans a list of objects: returns `(usable items, the 1-based positions in the list of entries that are not dicts,
    number of unusable dicts)`. When `value` is not a list it is treated as empty."""
    items: List[Mapping[str, Any]] = []
    malformed: List[int] = []
    skipped = 0
    for position, item in enumerate(value if isinstance(value, list) else [], start=1):
        if not isinstance(item, dict):
            malformed.append(position)
            continue
        if not usable(item):
            skipped += 1
            continue
        items.append(item)
    return items, tuple(malformed), skipped


# 只要求鍵存在，不檢查型別 ／ Only the key's presence is required; its type is not checked
ANY = FieldType("any", lambda key, value: None)
STRING = FieldType("string", lambda key, value: None if isinstance(value, str) else bi(
    f"欄位 '{key}' 必須是字串（收到 {_type_name(value)}）", f"field '{key}' must be a string (got {_type_name(value)})"))
OBJECT = FieldType("object", lambda key, value: None if isinstance(value, dict) else bi(
    f"欄位 '{key}' 必須是物件（收到 {_type_name(value)}）", f"field '{key}' must be an object (got {_type_name(value)})"))


def LIST_OF_OBJECTS(usable: Callable[[Mapping[str, Any]], bool], requirement: str) -> FieldType:  # noqa: N802
    """物件清單：不是清單就不合；清單不為空、卻沒有任何一項是 `usable` 的物件也不合（`requirement` 是雙語的規則說明，
    寫進原因裡，重新詢問時模型看得到英文半）。空清單合格（「什麼都沒找到」）；只有部分項目不能用時合格，由代理略過那些項目。
    `usable` 就是代理自己過濾項目用的同一個函式。
    A list of objects: anything but a list does not fit, and neither does a non-empty list in which no item is a
    `usable` object (`requirement` is the bilingual rule, put in the reason so a re-ask shows the model its English
    half). An empty list fits ("nothing found"); a list with only some unusable items fits and the agent skips them.
    `usable` is the very function the agent filters its items with."""
    def problem(key: str, value: Any) -> Optional[str]:
        if not isinstance(value, list):
            return bi(f"欄位 '{key}' 必須是物件清單（收到 {_type_name(value)}）",
                      f"field '{key}' must be a list of objects (got {_type_name(value)})")
        items, _, _ = _scan_object_list(value, usable)
        if value and not items:
            return bi(f"欄位 '{key}' 沒有任何可用的項目（共 {len(value)} 項）：{zh_only(requirement)}",
                      f"field '{key}' has no usable item ({len(value)} item(s)): {en_only(requirement)}")
        return None
    return FieldType("list of objects", problem, usable)


@dataclass(frozen=True)
class OutputSchema:
    """代理期望的回答形狀：`required` 的每個鍵都必須存在且符合型別；`any_of` 不為空時，至少要有一個鍵存在且符合型別。
    `extract_items` 直接從 `required`／`any_of` 裡的 `LIST_OF_OBJECTS` 欄位擷取可用的 items，代理不必另外宣告
    `ItemSource`。
    The shape of the answer an agent expects: every key in `required` must be present and fit its type; when `any_of`
    is not empty, at least one of its keys must be present and fit its type. `extract_items` extracts the usable items
    straight from the `LIST_OF_OBJECTS` field in `required` or `any_of`, so an agent never declares a separate
    `ItemSource`."""
    required: Mapping[str, FieldType] = field(default_factory=dict)
    any_of: Mapping[str, FieldType] = field(default_factory=dict)

    # 線上與快取回答才有的完整性約束，模擬回答沒有實際選票。
    # Completeness checks for live and cached answers. Simulated replies have no real votes.
    live_check: Optional[Callable[[Mapping[str, Any]], Optional[str]]] = None
    recoverable: Optional[Callable[[Mapping[str, Any]], bool]] = None

    def extract_items(
        self, data: Mapping[str, Any]
    ) -> Tuple[List[Mapping[str, Any]], Tuple[int, ...], int]:
        """從已通過形狀檢查的 `data` 擷取可用的 items：
        1. `required` 裡有 `LIST_OF_OBJECTS` 欄位時，回傳那個清單掃描出的 `(items, malformed_positions, skipped_count)`。
        2. `any_of` 裡有 `LIST_OF_OBJECTS` 欄位時（例如測試生成器的 `tests` 或單一頂層測試），先掃描那個清單；若清單沒有可用的
           item 但 `data` 本身通過同一條 `usable` 規則，就把整個 `data` 當作第 1 個 item（保留清單裡的 malformed／skipped 計數）。
        3. 都沒有時，整個 `data` 就是唯一的 item `([data], (), 0)`。
        Extracts the usable items from a shape-checked `data`:
        1. When `required` has a `LIST_OF_OBJECTS` field, returns `(items, malformed_positions, skipped_count)`
           scanned from that list.
        2. When `any_of` has a `LIST_OF_OBJECTS` field (e.g. the test generator's `tests` list or a single top-level
           test), scans that list first; if the list has no usable item and `data` itself passes the same `usable`
           rule, treats `data` as item 1 (keeping the list's malformed/skipped counts).
        3. Otherwise the whole `data` is the single item `([data], (), 0)`."""
        for name, kind in self.required.items():
            if kind.usable is not None:
                return _scan_object_list(data.get(name), kind.usable)
        for name, kind in self.any_of.items():
            if kind.usable is not None:
                items, malformed, skipped = _scan_object_list(data.get(name), kind.usable)
                if not items and kind.usable(data):
                    return [data], malformed, skipped
                return items, malformed, skipped
        return [data], (), 0


def parse_json_object(text: str) -> Optional[Dict[str, Any]]:
    """剝除 markdown 程式碼圍欄並安全地解析 JSON，並提供對話式退回路徑；擷取不到 JSON 物件時為 None。
    Strips markdown code fences and parses JSON safely, with conversational fallback; None when no JSON object can be
    extracted."""
    def unique(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("重複鍵 ／ Duplicate key")
        return result

    decoder = json.JSONDecoder(object_pairs_hook=unique)
    answer = None
    cursor = 0
    attempts = 0
    # 逐一讀取完整容器，禁止從陣列或多份答案中擷取局部物件。限制無效前綴的掃描成本。
    # Consume whole containers, never fragments of arrays or multiple answers. Bound malformed prefix scans.
    for match in re.finditer(r"[{\[]", text):
        if match.start() < cursor:
            continue
        attempts += 1
        if attempts > 32:
            return None
        try:
            parsed, cursor = decoder.raw_decode(text, match.start())
        except json.JSONDecodeError:
            continue
        except (ValueError, RecursionError):
            return None
        if not isinstance(parsed, dict) or answer is not None:
            return None
        answer = parsed
    return answer


def check_output(result: Any, schema: Optional[OutputSchema]) -> Optional[str]:
    """`result`（`parse_json_object` 的結果）不合 `schema` 時的雙語原因；合格時為 None。
    The bilingual reason `result` (what `parse_json_object` returned) does not fit `schema`; None when it does."""
    schema = schema or OutputSchema()
    if result is None:
        return REASON_NOT_VALID_JSON
    if not isinstance(result, dict):
        return bi(f"預期為 JSON 物件，實際為 {type(result).__name__}", f"expected a JSON object, got {type(result).__name__}")
    missing = [k for k in schema.required if k not in result]
    if missing:
        return bi(f"回應缺少必要鍵：{', '.join(missing)}", f"response is missing required key(s): {', '.join(missing)}")
    for key, kind in schema.required.items():
        problem = kind.problem(key, result[key])
        if problem is not None:
            return problem
    if schema.any_of:
        present = [k for k in schema.any_of if k in result]
        if not present:
            return bi(f"回應沒有任何一個預期的鍵：{', '.join(schema.any_of)}",
                      f"response has none of the expected key(s): {', '.join(schema.any_of)}")
        problems = [schema.any_of[k].problem(k, result[k]) for k in present]
        if all(p is not None for p in problems):
            # 每個出現的鍵都不合：逐一說明 ／ every key that is there does not fit: say why for each
            return bi("；".join(zh_only(p) for p in problems if p), "; ".join(en_only(p) for p in problems if p))
    return None


def mark_cached(reason: str) -> str:
    """取自回應快取的回答不合時，登記的原因標明來源，讓使用者知道一次不帶 --cache-only 的執行會重新詢問並更新快取。
    The booked reason of an unusable cached answer names its source, so the user knows one run without --cache-only
    re-asks and refreshes the cache."""
    return bi(f"{zh_only(CACHED_ANSWER_PREFIX)}：{zh_only(reason)}", f"{en_only(CACHED_ANSWER_PREFIX)}: {en_only(reason)}")
