"""白箱驗證者與強化建議分類器共用的投票機制（#249）：解析一張票所指的索引、判斷一張票可不可以用、回答的形狀、把回答的
項目對應成各模型別名的票，以及這種呼叫的宣告。各代理自己保留的是：裁決的詞彙與說明它的文字、通道、呼叫種類、每次呼叫的批次、
提示詞，以及票怎麼變成結果。
The voting machinery the white-box verifier and the Hardening classifier share (#249): parsing the index a vote
refers to, deciding whether a vote is usable, the answer's shape, mapping the answer's items to one model alias's
votes, and the declaration of such a call. What each agent keeps is its own: the verdict vocabulary and the text
that states it, the channels, the call kind, the per-call batch, the prompts, and how votes become a result."""
import logging
from typing import Any, Callable, List, Mapping, Optional, Tuple

from vibeharness.core.agent_call import AgentCall, CallContext, CallKind, Channel
from vibeharness.core.i18n import bi
from vibeharness.core.model_output import LIST_OF_OBJECTS, OutputSchema
from vibeharness.core.models import VerificationVote


def parse_index(value: object) -> Optional[int]:
    """一張票所指的清單索引。模型常把數字加上引號（"0"），以前會默默丟掉那一票；布林值不是索引，即使 bool 是 int 的
    子類別。
    The listing index a vote refers to. Models often quote numbers ("0"), which used to discard the vote silently;
    booleans are not indices even though bool subclasses int."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        # 只收 ASCII 十進位數字：Unicode 上標（如 "²"）會讓 isdigit() 為真卻令 int() 拋出 ValueError（#385）
        # Accept ASCII decimal digits only: Unicode superscripts like "²" pass isdigit() yet make int() raise ValueError (#385)
        if text.isascii() and text.isdigit():
            digits = text.lstrip("0") or "0"
            return int(digits) if len(digits) <= 18 else None
    return None


def is_usable_vote(item: Mapping[str, object], count: int, vocabulary: Tuple[str, ...]) -> bool:
    """一張票可以使用：`index` 能解析成 0 到 `count - 1`（這次列出的項目數）之間的整數，`verdict` 是 `vocabulary` 裡的
    一個（不分大小寫）。代理略過其他的票，閘道的形狀檢查也用同一個判斷。
    A vote is usable: its `index` parses to an integer from 0 to `count - 1` (the items listed in this call) and its
    `verdict` is one of `vocabulary` (any case). The agents skip the other votes, and the gateway's shape check uses
    the same rule."""
    local = parse_index(item.get("index"))
    return local is not None and 0 <= local < count and str(item.get("verdict", "")).strip().lower() in vocabulary


def votes_schema(count: int, vocabulary: Tuple[str, ...], requirement: str) -> OutputSchema:
    """投票回答的形狀（core/model_output.py）：`verdicts` 是物件清單，不為空時至少要有一張可用的票；index 的範圍取決於
    這次呼叫列出幾項，所以每次呼叫各建一份。`requirement` 是代理自己寫的雙語說明（寫死在代理裡，英文半才查得到）。
    The shape of a voting answer (core/model_output.py): `verdicts` is a list of objects, with at least one usable
    vote when it is not empty; the index range depends on how many items this call lists, so each call builds its
    own. `requirement` is the agent's own bilingual text (written out in the agent, so its English half can be
    checked)."""
    def complete(data: Mapping[str, Any]) -> Optional[str]:
        votes = data["verdicts"]
        if (len(votes) == count and all(isinstance(v, dict) and is_usable_vote(v, count, vocabulary) for v in votes)
                and len({parse_index(v["index"]) for v in votes}) == count):
            return None
        return bi(f"每個索引須恰有一張有效票，共 {count} 張", f"Return exactly one valid vote per index, {count} in total")

    return OutputSchema(live_check=complete, required={"verdicts": LIST_OF_OBJECTS(
        usable=lambda item: is_usable_vote(item, count, vocabulary), requirement=requirement,
    )})


def map_votes(items: List[Mapping[str, Any]], ctx: CallContext,
              extra: Optional[Callable[[Mapping[str, Any]], Mapping[str, str]]] = None) -> List[Tuple[int, VerificationVote]]:
    """把一次投票呼叫的可用票對應成 (項目的索引, 票)：context 是 (模型別名, 這次列出的項目索引)；同一個 index 只算第一張；
    模擬輸出的票一律略過（樣板判斷不了針對目標的項目）。有給 `extra` 時，它從一張票取出更多 VerificationVote 的欄位
    （強化建議分類的依據、出處與引文，#431）。
    Maps one voting call's usable votes to (item index, vote): the context is (model alias, the indices of the items
    listed in this call); only the first vote on an index counts, and Simulated output's votes are always ignored (a
    template cannot judge target-specific items). `extra`, when given, returns more VerificationVote fields from an item
    (the Hardening classifier's basis, source and quote, #431)."""
    if ctx.simulated:
        return []
    alias, idxs = ctx.context
    votes: List[Tuple[int, VerificationVote]] = []
    seen = set()
    for item in items:
        local = parse_index(item.get("index"))
        if local is None or local in seen:
            continue
        seen.add(local)
        votes.append((idxs[local], VerificationVote(
            model_alias=alias, model_name=ctx.model_name, verdict=str(item.get("verdict", "")).strip().lower(),
            reason=str(item.get("reason") or ""), **(extra(item) if extra else {}),
        )))
    return votes


def voting_call(count: int, vocabulary: Tuple[str, ...], requirement: Callable[[int], str],
                channels: Tuple[Channel, ...], kind: CallKind, logger: logging.Logger,
                extra: Optional[Callable[[Mapping[str, Any]], Mapping[str, str]]] = None) -> AgentCall:
    """一次投票呼叫的宣告：schema 的 index 範圍取決於這次列出幾項，所以每次呼叫各建一份；mapper 是 `map_votes`；模擬輸出
    沒有票。詞彙、依列出項目數寫出的說明、通道、種類與 logger 由代理提供，`extra` 也是（見 `map_votes`）。
    The declaration of one voting call: the schema's index range depends on how many items this call lists, so each
    call builds its own; the mapper is `map_votes`; Simulated output holds no votes. The vocabulary, the requirement
    for a given item count, the channels, the kind and the logger come from the agent, and so does `extra` (see
    `map_votes`)."""
    return AgentCall(
        schema=votes_schema(count, vocabulary, requirement(count)),
        mapper=lambda items, ctx: map_votes(items, ctx, extra), channels=channels, logger=logger,
        kind=kind,
        simulated=lambda agent_id, alias: {"verdicts": []},
    )
