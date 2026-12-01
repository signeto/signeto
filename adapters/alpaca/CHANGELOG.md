# @signeto/adapter-alpaca

## 0.1.0

### Minor Changes

- fcafd0f: Alpaca order cards say the order's terms in words ("buy 3 AAPL at market", "limit 150.00, good till canceled")
  instead of "limit price null, time in force day", with the last trade on a second line: `alpaca.place_order` v3 and
  `alpaca.cancel_order` v2 are in the builtin registries, and the adapter sends them. The order's type, limit price and
  time in force stay signed; execute refuses an order whose signed terms don't match it. A buy limit order now reads
  the latest trade too (shown, not used to value it).
- f6af569: New `@signeto/adapter-alpaca`, a custody adapter for Alpaca paper trading: place and cancel orders, read positions and orders. At most one write request per approval, with the action id as `client_order_id`; a lost order answer is looked up, never resent, and reported as an unknown outcome when it can't be confirmed. Orders are valued at the price they can trade at (a sell limit at the higher of its limit and the latest trade), sells must reduce a long position (no shorting), market orders need an open market and a recent trade, and orders valued from the market are refused past 5% drift. `@signeto/protocol` bundles the `alpaca.cancel_order`, `alpaca.read_positions` and `alpaca.read_orders` v1 templates.

### Patch Changes

- Updated dependencies [fcafd0f]
- Updated dependencies [9bd05f0]
- Updated dependencies [d1bee5b]
- Updated dependencies [f6af569]
- Updated dependencies [de22055]
  - @signeto/protocol@0.2.0
  - @signeto/adapter-sdk@0.1.1
