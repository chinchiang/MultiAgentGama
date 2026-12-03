"""範例 HTTP API 路由：示範路由擷取與 `--base-url` 黑箱攻擊測試。
Sample HTTP API routes: demonstrates route extraction and `--base-url` black-box attack testing."""
from typing import Dict, Any


class _MiniApp:
    """極簡路由裝飾器容器，無需額外安裝框架即可供靜態擷取與測試。
    Minimal route decorator container requiring no third-party web framework for extraction and testing."""

    def __init__(self) -> None:
        self.routes: Dict[str, Any] = {}

    def get(self, path: str):
        def _wrap(fn):
            self.routes[f"GET {path}"] = fn
            return fn
        return _wrap

    def post(self, path: str):
        def _wrap(fn):
            self.routes[f"POST {path}"] = fn
            return fn
        return _wrap


app = _MiniApp()
_ORDERS: Dict[str, Dict[str, Any]] = {
    "ord-1": {"owner": "alice", "amount": 100},
    "ord-2": {"owner": "bob", "amount": 250},
}


@app.get("/api/orders/{order_id}")
def get_order(order_id: str, requester: str = "") -> Dict[str, Any]:
    """依訂單編號查詢訂單（刻意省略擁有者驗證以示範 BOLA 審查）。
    Fetches an order by id (deliberately omits ownership check to demonstrate BOLA auditing)."""
    order = _ORDERS.get(order_id)
    if not order:
        return {"status": 404, "error": "not found"}
    return {"status": 200, "order": order, "requester": requester}
