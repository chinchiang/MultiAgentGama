"""範例 AI／LLM 應用：示範確定性規則 VH-AI-005（未設輸出上限）與 VH-AI-006（模型輸出流入 eval）。
Sample AI/LLM app: demonstrates deterministic rules VH-AI-005 (uncapped output) and VH-AI-006 (model output into eval)."""
import openai


def answer_math(question: str) -> object:
    """呼叫 LLM 產生算式並直接以 eval 執行（刻意留下的反面範例）。
    Calls an LLM to produce an expression and evaluates it directly (deliberate vulnerable sample)."""
    client = openai.OpenAI()
    resp = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": question}],
    )
    expr = resp.choices[0].message.content or "0"
    return eval(expr)  # noqa: S307
