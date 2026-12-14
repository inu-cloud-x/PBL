# Evaluation-only policy variant

The production 25-class policy and application bundle remain unchanged. Seven valid initialized configurations are tested: the three original training configurations, a new single-peer B configuration, changed legitimate peer roles, a changed keepalive property, and maxInboundMessageSize expressed as an Integer.

The SDK's documented reflective Netty property mechanism requires a boxed Integer for maxInboundMessageSize(int). The original source's field/property graph and the actual unfiltered ledger query establish that this is a legitimate connection configuration. The frozen policy does not list java.lang.Integer. The separately authored v2 evaluation policy adds this exact final JDK numeric wrapper class and no wildcard; it retains every original graph/byte limit. Integer's primitive numeric state is needed for the connection option; it is not an application-defined deserialization hook or gadget. Normal restoration and the complete benign corpus are rerun against v2. This file is a manual review rationale, not automatic approval from runtime observations.

The variant is never installed into the production policy Secret. Frozen and reviewed-policy results are reported separately. A held-out configuration rejection under the frozen policy remains an observed compatibility limitation.
