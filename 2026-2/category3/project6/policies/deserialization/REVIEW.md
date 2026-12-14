# Explicit class policy review

The profiling command writes a **candidate**, never the deployed policy. The approved list was separately reviewed and explicitly authored after the two real initialized channel artifacts were observed.

* Channel, Peer, Orderer, PeerOptions and their role/block-type enums represent SDK configuration. Their exact SDK classes are allowed; no SDK package wildcard is used.
* Properties and its Hashtable superclass store endpoint properties; synchronized collection/map/set wrappers, HashMap, HashSet and LinkedList store SDK channel/peer/orderer configuration. EnumSet's proxy and concrete set reconstruct the finite peer roles.
* Enum and Number superclasses, Boolean, Long, and TimeUnit support those values and SDK time settings.
* Byte arrays carry test TLS certificates. Object/Enum arrays and Map.Entry arrays are internal collection/enum reconstruction allocations. Their lengths and each encountered element class remain filtered independently.

Observed two-channel maxima: depth 8, references 186, array length 875, input size 6271 bytes, 187 filter callbacks per restoration. Limits (depth 32, references 2048, array 8192, input 65536) provide configuration headroom for this prototype. They are engineering bounds, not globally safe Java limits. Every class deserialization hook remains part of the trusted class review surface. String contents and channel approval require D2. Different TLS/endpoint/SDK configurations require a fresh profile and review.
