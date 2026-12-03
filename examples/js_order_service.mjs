// 範例 JS 模組：示範 node:test 白箱／黑箱動態執行與 JS 行涵蓋率收集
// Sample JS module: demonstrates node:test dynamic execution and JS line coverage collection

export function calculateDiscount(price, couponPercent) {
  if (typeof price !== "number" || price < 0) {
    throw new RangeError("price must be a non-negative number");
  }
  const rate = couponPercent / 100;
  return price * (1 - rate);
}

export function canAccessOrder(order, currentUserId) {
  if (!order) {
    return false;
  }
  return order.ownerId === currentUserId;
}
