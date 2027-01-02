# Changelog

What each release changed for you, newest first. Each line is a commit's summary, linked to its full description and diff. Releases before 5.2.4 are described by their release commits.

## 7.6.0 - 2027-01-02

### Features

- List a database column’s possible values, labels and descriptions ([`ca62108`](https://github.com/vpndetection-io/sdk-dotnet/commit/ca62108aa40219adf4a2f51f3d132b9f096b5d08))

### Fixes

- Ignore empty alternatives in block conditions and match is_bogon ([`34d47aa`](https://github.com/vpndetection-io/sdk-dotnet/commit/34d47aabbed34ff82537b3ddaee52accd62abba1))
- Keep a login out of the OAuth link when BaseUrl starts with backslashes ([`1b63a9f`](https://github.com/vpndetection-io/sdk-dotnet/commit/1b63a9f06895e6bd121bd65ee9a0f523d71c7ed5))
- Give each caller a separate copy of a cached lookup ([`f43238a`](https://github.com/vpndetection-io/sdk-dotnet/commit/f43238a0cbc63522b092504db57e2d746956fa01))
- Keep batch answers separate for two spellings of the same address ([`a21c8d2`](https://github.com/vpndetection-io/sdk-dotnet/commit/a21c8d21f9baed1cfde0ad1b9f163541b9fc545a))
- Reject broken UTF-16 in a batch and keep visitor text out of entry errors ([`3454a8d`](https://github.com/vpndetection-io/sdk-dotnet/commit/3454a8dfccc8e5184091385ee26e77008e306e9a))
- Let System.Text.Json write middleware options with callbacks ([`b203f9f`](https://github.com/vpndetection-io/sdk-dotnet/commit/b203f9ffe705c996c983be5fc4080d3323d1f3f6))
- Warn once when ApiKey is an empty or whitespace-only string ([`881151c`](https://github.com/vpndetection-io/sdk-dotnet/commit/881151c50c5da0758155d7d7bc70cf4ae7ac341c))
- Read a database error before its rc when both are present ([`0a605e6`](https://github.com/vpndetection-io/sdk-dotnet/commit/0a605e673ed427c49764126dfa3284926bac7e07))
- Recognize more crawlers when AllowBots is on ([`a8a3087`](https://github.com/vpndetection-io/sdk-dotnet/commit/a8a308721459d037ede3fe325658f09758924107))

## 7.5.1 - 2026-12-29

### Fixes

- Middleware: read a visitor's address that a proxy wrote with its port ([`56f9e83`](https://github.com/vpndetection-io/sdk-dotnet/commit/56f9e83a1047f35f88272b64aa862efe6aa9d765))
- Refuse a BaseUrl with an @ past its host, where a password may have ended ([`ad12ee4`](https://github.com/vpndetection-io/sdk-dotnet/commit/ad12ee4c874fea82fa8e5aa2ca51e73abece9c10))
- Leave a BaseUrl's login and a supplied HttpClient out of options written as JSON ([`3fa8fdf`](https://github.com/vpndetection-io/sdk-dotnet/commit/3fa8fdf11fd4501c040cabdd416276dea391dc83), [`51960ff`](https://github.com/vpndetection-io/sdk-dotnet/commit/51960ffd40aee3ea3307868b60f9e8bb0d54b8af))
- AuthorizationUrl: leave out the login of a BaseUrl that starts with // ([`e17c892`](https://github.com/vpndetection-io/sdk-dotnet/commit/e17c8926ba4bc14200284049e55024d96aa56124))
- Middleware: recognize three more crawlers ([`343d87e`](https://github.com/vpndetection-io/sdk-dotnet/commit/343d87e776c932613eec0aca671ff13aa976ed05))

## 7.5.0 - 2026-12-28

### Features

- Lookups: say how a residential or mobile proxy matched ([`a43665a`](https://github.com/vpndetection-io/sdk-dotnet/commit/a43665a9d8626855e2d17e43d40ced7144ddf4e8))

### Fixes

- Batches: cut requests by size too, so over-long lines fail alone ([`831c2ae`](https://github.com/vpndetection-io/sdk-dotnet/commit/831c2ae3fad4fe29a0ffacd6df8a867106ebe076))
- Batches: a missing or unreadable entry carries the status served ([`3da0551`](https://github.com/vpndetection-io/sdk-dotnet/commit/3da0551fae8f4ee342fda24416c418d3c97ee429))
- Downloads: hand back only a whole http or https link ([`6339262`](https://github.com/vpndetection-io/sdk-dotnet/commit/6339262dddf082bc9e3d5564665ec844ea3cd37f))
- Leave the API key out of options written as JSON ([`7a61ffb`](https://github.com/vpndetection-io/sdk-dotnet/commit/7a61ffb27d8f189cacd9700760e54a8ab94ef6f7))
- Middleware: recognize five more crawlers ([`3f0eb47`](https://github.com/vpndetection-io/sdk-dotnet/commit/3f0eb473b2b95aa340a15b5244d8810dfe7dc08a))

## 7.4.2 - 2026-12-27

### Fixes

- Middleware: recognize 4 more crawlers ([`858947d`](https://github.com/vpndetection-io/sdk-dotnet/commit/858947d1a1fe92b67d3c611f07524fd1deb66867))
- Middleware: log a wrong base URL, which answers every lookup with a 404 ([`0c71388`](https://github.com/vpndetection-io/sdk-dotnet/commit/0c71388cdb9a081cfaf3266b6ee0f6f9b0da6024), [`737e501`](https://github.com/vpndetection-io/sdk-dotnet/commit/737e501d0c1514f81eff77e70d06d332f772e4b9))
- AllowBots: stop reading a very long User-Agent for a crawler's name ([`14d7a8d`](https://github.com/vpndetection-io/sdk-dotnet/commit/14d7a8d950506d58b322011b1855aaf1a8accc67))
- Downloads: report a link that cannot be fetched as VpnDetectionException ([`ec0a31f`](https://github.com/vpndetection-io/sdk-dotnet/commit/ec0a31f045402235b3204bda144483eddd6a766c))
- Read a well-formed answer under any 2xx, not the documented 200 alone ([`8695d76`](https://github.com/vpndetection-io/sdk-dotnet/commit/8695d7646c7c9055f14bba50d9209e2e92d2b627))
- Refuse a BaseUrl no request can be built from, or with a query or fragment ([`06b1925`](https://github.com/vpndetection-io/sdk-dotnet/commit/06b192555f36f80805e473b17b801edcd94aa3a3))
- AuthorizationUrl: leave out a user and password held in the base URL ([`f66ec5c`](https://github.com/vpndetection-io/sdk-dotnet/commit/f66ec5c92dbdda43c53442319efdc2c20b7bc529), [`221a3fd`](https://github.com/vpndetection-io/sdk-dotnet/commit/221a3fd6857fb5b65f3763d0fd0d0826ed22c74c))

## 7.4.1 - 2026-12-26

### Fixes

- Refuse an answer that serves a member of a detail object as null ([`4b0bce6`](https://github.com/vpndetection-io/sdk-dotnet/commit/4b0bce6d92d738c680c0857b3e53bbdbead7d3bf))
- Middleware: recognize 8 more crawlers ([`885b45a`](https://github.com/vpndetection-io/sdk-dotnet/commit/885b45a79a83f5ebb220f4664d4ec97564c77483))

## 7.4.0 - 2026-12-25

### Features

- Middleware: say when a crawler's agent was withheld from the lookup ([`cc191b5`](https://github.com/vpndetection-io/sdk-dotnet/commit/cc191b5983bca1b4362f19f8127b1d36322134f6))

### Fixes

- Lookup: refuse text that is no IP address, with nothing sent ([`2e877ab`](https://github.com/vpndetection-io/sdk-dotnet/commit/2e877abab7b0c2e05b5f5c00f2eb102cb247842d))
- IsBogon: an address with an empty zone is no address ([`c45ad89`](https://github.com/vpndetection-io/sdk-dotnet/commit/c45ad8951d9fef39676d3a62770756ed7a6d3b79))
- Report a value too long for a URL as a BadRequest, with nothing sent ([`b65c225`](https://github.com/vpndetection-io/sdk-dotnet/commit/b65c22591cf3dafc0341789dc4a9b9c51f8e738e))
- Refuse a lookup answer holding null where the API sends none ([`e52aa3c`](https://github.com/vpndetection-io/sdk-dotnet/commit/e52aa3cbd55cee714754318082b9cc6748b8e4b3))
- Middleware: recognize seven more crawlers ([`b5ee351`](https://github.com/vpndetection-io/sdk-dotnet/commit/b5ee351f57cd3e10bcfb3bc59e5ff786df1d92f6))

## 7.3.0 - 2026-12-24

### Features

- Middleware: log a refused key and a failing lookup ([`d4440a6`](https://github.com/vpndetection-io/sdk-dotnet/commit/d4440a65d2930435dd2696aa60317e3b46313b3b))
- Middleware: warn when built with no API key ([`ef84ef9`](https://github.com/vpndetection-io/sdk-dotnet/commit/ef84ef9a4ece316159eee3ecff1dc0b9f8d585c6))

### Fixes

- Middleware: cut a long User-Agent to the 1,024 bytes the API reads ([`202b542`](https://github.com/vpndetection-io/sdk-dotnet/commit/202b542a8a93e8d6e3eb995c0ae655f6acade5af))
- Middleware: warn of a condition on a member missing inside an object ([`0524490`](https://github.com/vpndetection-io/sdk-dotnet/commit/0524490039a36b454c7baa45a09dfe3ca7a14b12))
- Middleware: refuse a bound written as a plain map ([`2daf5d6`](https://github.com/vpndetection-io/sdk-dotnet/commit/2daf5d6989ce58d99437551b2929e6863c72ede3))
- A connection reset while an answer is read is a retried Network error ([`e6c7355`](https://github.com/vpndetection-io/sdk-dotnet/commit/e6c73559e54256b64e5c42da8c4c4771cd7fdafb))
- Keep the whole library in an app published trimmed ([`09ac0c8`](https://github.com/vpndetection-io/sdk-dotnet/commit/09ac0c825ac29973649b67c9b96786bf77c2c350))
- OAuth calls work in an app published trimmed ([`3ae8573`](https://github.com/vpndetection-io/sdk-dotnet/commit/3ae85739dcde46d65f40db0c5252e6ec43bb66c9))
- IsBogon: a number or a short form is no address ([`d1e8509`](https://github.com/vpndetection-io/sdk-dotnet/commit/d1e850909732b08f9c45627ae0a06e7b88825bf1))
- OAuth: read Retry-After as the server sent it ([`316d305`](https://github.com/vpndetection-io/sdk-dotnet/commit/316d305bfd8f7262debc8a92874800b9336227a5))
- Middleware: AllowBots sends the User-Agent of 8 more named crawlers ([`50bc3de`](https://github.com/vpndetection-io/sdk-dotnet/commit/50bc3defb316f448273062ad69fb67dcdf90f387))
- Spec 2026.12.23: reworded descriptions ([`652de43`](https://github.com/vpndetection-io/sdk-dotnet/commit/652de43206b6ca642a84b1d5b390ca9e425cd5fe))

## 7.2.4 - 2026-12-23

### Fixes

- Middleware: name a non-public client address without its zone ([`c6ae672`](https://github.com/vpndetection-io/sdk-dotnet/commit/c6ae672f1f3e5e394bf20dcf0d67da0d322acf4d))
- Middleware: allowBots remembers only a public address ([`bf2b087`](https://github.com/vpndetection-io/sdk-dotnet/commit/bf2b087265950e598a1f93142a1f943c53574897))
- Middleware: allowBots sends the User-Agent of 14 more named crawlers ([`5f781cb`](https://github.com/vpndetection-io/sdk-dotnet/commit/5f781cb379979c775cd45816168961287fd3a5a8))
- Spec 2026.12.22.2: a spent quota, in place of an allowance ([`ed6ddff`](https://github.com/vpndetection-io/sdk-dotnet/commit/ed6ddffcc7326ce796e64caf943f18054481c6bc))

## 7.2.3 - 2026-12-22

### Fixes

- Bogon: judge a zoned IPv6 address without its zone ([`a11d382`](https://github.com/vpndetection-io/sdk-dotnet/commit/a11d382005f69fcf0ffb90e110c9f23af37c41d8))
- Middleware: warn of a non-public client address once ([`827e573`](https://github.com/vpndetection-io/sdk-dotnet/commit/827e573a50b83813f87c67bdfe92d8ac8b0dbb19))
- Spec 2026.12.22: the ISP proxy confidence levels reworded ([`3eaf21a`](https://github.com/vpndetection-io/sdk-dotnet/commit/3eaf21a6d10d90f74fef123630109da017cd5f02))
- Crawler terms: six more bots ([`77cb573`](https://github.com/vpndetection-io/sdk-dotnet/commit/77cb573aac5868fa2ab447803d8c72cfe8fd1e9c))

## 7.2.2 - 2026-12-20

### Fixes

- Middleware: a bound with a NaN limit is refused when it is built ([`a976044`](https://github.com/vpndetection-io/sdk-dotnet/commit/a9760442d8e3b83108f34831eaeee8726734f8d4))
- A redirect to a database file without a link is a retried server error ([`9c1e429`](https://github.com/vpndetection-io/sdk-dotnet/commit/9c1e429403b081e003698c9d212a2bae9d7d8385))
- Capped answer: say the organization's quota is used up ([`49ab903`](https://github.com/vpndetection-io/sdk-dotnet/commit/49ab903f9838116a35f1aa78937103992e0918c2))
- Crawler terms: six more bots ([`d9608c0`](https://github.com/vpndetection-io/sdk-dotnet/commit/d9608c007be352e36027f6ef92ecc4debe179202))
- Crawler terms: seven more bots ([`6aaaaaf`](https://github.com/vpndetection-io/sdk-dotnet/commit/6aaaaaf646e324c29a32c015f6e4d8a978528617))
- Crawler terms: Adyen and AlertSite ([`5ac6af8`](https://github.com/vpndetection-io/sdk-dotnet/commit/5ac6af845346632f56f80d1285fd47cf4db05e0c))
- Crawler terms: four more bots ([`41339f5`](https://github.com/vpndetection-io/sdk-dotnet/commit/41339f576fc351f7192d8ad0881660ff5dc62522))
- Crawler terms: nine more bots ([`090160e`](https://github.com/vpndetection-io/sdk-dotnet/commit/090160ed1aa48f97755e4c34276c1157c718b1d2))
- Crawler terms: daum/ and www.deadlinkchecker.com ([`c9993f5`](https://github.com/vpndetection-io/sdk-dotnet/commit/c9993f5361ef62c6b3323cb742f001c1d03f5335))
- Middleware: AllowBots sends the agents of 5 more crawlers ([`ae55886`](https://github.com/vpndetection-io/sdk-dotnet/commit/ae55886d9f6946166a609ee2d5e6242586ab0704))
- Spec 2026.12.14.3: a paid plan answers its own fields ([`bad1485`](https://github.com/vpndetection-io/sdk-dotnet/commit/bad148592aad7b61c4d0d0362f47782296efc75c))
- Spec 2026.12.14: an ISP proxy's medium confidence names no confirmed seller ([`73573fa`](https://github.com/vpndetection-io/sdk-dotnet/commit/73573fad6e52147db6efa72d847fb508b2fb7896))

## 7.2.1 - 2026-12-13

### Fixes

- Cache: refuse a TTL or size it cannot hold when the client is built ([`e3ac35e`](https://github.com/vpndetection-io/sdk-dotnet/commit/e3ac35e6063c70f9b66d8e9f4f91e12f05675c37))
- Middleware: AllowBots sends the agents of 4 more crawlers ([`da0e6eb`](https://github.com/vpndetection-io/sdk-dotnet/commit/da0e6eb2fb55fcdadf8aeb182d1a7b19079d82f0))
- Middleware: AllowBots sends the agents of 7 more crawlers ([`55ceab9`](https://github.com/vpndetection-io/sdk-dotnet/commit/55ceab98be7664284facec6ff0bd02f5d6a62a1f))
- Cache: one entry for every spelling of an IPv6 address ([`0ad0cde`](https://github.com/vpndetection-io/sdk-dotnet/commit/0ad0cdea3f89cecfc42de860f14abbd0471f3a9d))
- Middleware: AllowBots sends the agents of 9 more crawlers ([`8eb27f4`](https://github.com/vpndetection-io/sdk-dotnet/commit/8eb27f438fcd90038aed0e7b2bee4101c8381e58))
- Middleware: allow_bots sends the agents of 5 more crawlers ([`2d43b71`](https://github.com/vpndetection-io/sdk-dotnet/commit/2d43b711d719ffb2bfc8caf33efd08e5ac49fa3f))
- Middleware: allow_bots sends the agents of 5 more crawlers ([`71fcc4f`](https://github.com/vpndetection-io/sdk-dotnet/commit/71fcc4f2a48b734077e10c3ed1e10474cea4c3d8))
- Spec 2026.12.06: a public proxy flag turns false 90 days after the last sighting ([`3f4be57`](https://github.com/vpndetection-io/sdk-dotnet/commit/3f4be57c219fa60cdea381fb6bc61d8e19042d60))
- Middleware: allow_bots sends the agents of 36 more crawlers ([`2fea21f`](https://github.com/vpndetection-io/sdk-dotnet/commit/2fea21f5a3321f11bd84598785c6680727a69c32))
- Spec 2026.12.05.2: a proxy flag turns false 90 days after the last sighting ([`79d4360`](https://github.com/vpndetection-io/sdk-dotnet/commit/79d436071cd643862c6ea031489c663123f66676))

## 7.2.0 - 2026-12-05

### Features

- ISP Proxy IP: is_ispproxy and ispproxy on every answer: `Result.IsIspproxy` and `Result.Ispproxy` (provider, provider name, first and last day listed, and a `Confidence` of high, medium or low, read as served when the API adds a value), null where the plan does not carry them ([`43299d1`](https://github.com/vpndetection-io/sdk-dotnet/commit/43299d180d0a6b721f183aa2833c52f6b4123844))
- Middleware: log a spent quota (429 quota_exceeded) once a minute: a key past its quota is logged through `OnError` at error level, as a capped answer is, at most once a minute per middleware; the request still passes with nothing attached ([`254c93f`](https://github.com/vpndetection-io/sdk-dotnet/commit/254c93fa479c3d9be330afad555bdfccca1897e3))

## 7.1.0 - 2026-11-29

### Features

- Raise CappedAnswerException for a capped answer: `LookupAsync`, `MyIpAsync` with a key, a batch entry's value and a cache hit now raise it, a `VpnDetectionException` of kind `QuotaExceeded` (status 200, not retryable) with the basics as `Result`. A `catch (VpnDetectionException)` and a check on `Kind` still catch it, and a spent quota that arrives as a 429 stays the plain `VpnDetectionException`; a test asserting the exact type of a capped answer, such as xunit's `Assert.ThrowsAsync<VpnDetectionException>`, names `CappedAnswerException` ([`047467a`](https://github.com/vpndetection-io/sdk-dotnet/commit/047467ae53338e2c23f191d4b333e76aac43c655))

## 7.0.0 - 2026-11-29

### Breaking changes

- Raise quota_exceeded for an answer with cap_reached true: `LookupAsync`, `MyIpAsync` with a key and every batch entry, fresh or from the cache, raise a `VpnDetectionException` of kind `QuotaExceeded` (status 200, not retryable) with the basics as its new `Result`; a batch entry's value is that error ([`8920696`](https://github.com/vpndetection-io/sdk-dotnet/commit/8920696c92eda84142aee4ef6040d271c142858f))
- `Result.TrialExpired` is gone with the API's `trial_expired`, and the 60 second cache cap keys on `CapReached` alone ([`8920696`](https://github.com/vpndetection-io/sdk-dotnet/commit/8920696c92eda84142aee4ef6040d271c142858f))
- `Result.IsVpn` and `Asn.Type` are `bool?` and `string?`, null where an answer leaves them out and never `false` or an empty string ([`8920696`](https://github.com/vpndetection-io/sdk-dotnet/commit/8920696c92eda84142aee4ef6040d271c142858f))
- `VpnDetail.Method`, never returned since October, is gone ([`8920696`](https://github.com/vpndetection-io/sdk-dotnet/commit/8920696c92eda84142aee4ef6040d271c142858f))

### Features

- Middleware: a capped lookup fails open with nothing attached (`FailClosed` refuses it) and logs through the new `OnError` option, naming `quota_exceeded`, at most once a minute ([`8920696`](https://github.com/vpndetection-io/sdk-dotnet/commit/8920696c92eda84142aee4ef6040d271c142858f))

## 6.8.0 - 2026-11-29

### Features

- Read an answer without is_vpn ([`c1ebcae`](https://github.com/vpndetection-io/sdk-dotnet/commit/c1ebcaece313634643fffb0a47a6caaacef0c04d))

### Fixes

- README: the free plan's lookups, with a key and without one ([`157ff12`](https://github.com/vpndetection-io/sdk-dotnet/commit/157ff12bb50597bfee6a45a1081028d1160bd441))

## 6.7.1 - 2026-11-28

### Fixes

- Middleware: a bogon's answer reports no missing member ([`5d9ed35`](https://github.com/vpndetection-io/sdk-dotnet/commit/5d9ed354212b60d5f14ea5a28da90b1a03795bf1))
- Re-pin the spec to 2026.11.27: wording only, and say a spent trial is not renewed ([`0db37ec`](https://github.com/vpndetection-io/sdk-dotnet/commit/0db37ecf5b65ba33db8b1a55444c2f5ff5f08d82))

## 6.7.0 - 2026-11-27

### Features

- Read an answer without the AS's type ([`03ddd27`](https://github.com/vpndetection-io/sdk-dotnet/commit/03ddd27a6b0e3f8a0f40ebe434ecb4ac8c5bf9ef))

### Fixes

- README: the bot flag and the AS's type are a paid plan's ([`3487a89`](https://github.com/vpndetection-io/sdk-dotnet/commit/3487a89652996e09542808f58436a14e4e00c8c5))

## 6.6.1 - 2026-11-26

### Fixes

- Middleware: a condition on the verdict is no plan gap for a request that sent no agent ([`3518db2`](https://github.com/vpndetection-io/sdk-dotnet/commit/3518db2086da7814f857e4dde4946d7cb0777f4c))

## 6.6.0 - 2026-11-26

### Features

- Middleware: AllowBots sends only a crawler's User-Agent, at most four an address ([`b466332`](https://github.com/vpndetection-io/sdk-dotnet/commit/b46633215975d813ea2351ccc934c8957e81a0b0))

### Fixes

- README: the verdict for a browser or script is Verdict.Not_bot ([`5c52ad0`](https://github.com/vpndetection-io/sdk-dotnet/commit/5c52ad0f54c02ccaffe3a75794ffcbc5402635a4))

## 6.5.1 - 2026-11-25

### Fixes

- README: one paid plan, Data; the entitlement example names it ([`83fb900`](https://github.com/vpndetection-io/sdk-dotnet/commit/83fb900ad306cf9365e5c62645a978bad5f07e6d))
- Spec 2026.11.25: doc comments name a paid plan, the entitlement example the Data plan ([`a6a1c84`](https://github.com/vpndetection-io/sdk-dotnet/commit/a6a1c8470223aaa162cbe139093d025ee669537e))
- Doc comments: a field is on a paid plan, not on every paid plan ([`2b6e98f`](https://github.com/vpndetection-io/sdk-dotnet/commit/2b6e98f85bdd2d0d2b77991b76f730738b94ba42))

## 6.5.0 - 2026-11-24

### Fixes

- Middleware: a condition on a list member matches any element ([`8d57197`](https://github.com/vpndetection-io/sdk-dotnet/commit/8d5719749b6f51874b53368e76896c807574a19c))

## 6.4.0 - 2026-11-24

### Features

- Re-pin the spec to 2026.11.23, every public type kept as it was ([`611103f`](https://github.com/vpndetection-io/sdk-dotnet/commit/611103fd9ade5410f1d18151d852b901c373c86d))
- Send a visitor's user agent with a lookup or a batch ([`9763ec2`](https://github.com/vpndetection-io/sdk-dotnet/commit/9763ec25ee7dfaa0f07e2150700131441792dbea))
- Middleware: AllowBots lets a verified crawler through ([`b3a5dfe`](https://github.com/vpndetection-io/sdk-dotnet/commit/b3a5dfe98ebbb837e66b514c16aecbe59f048657))

### Fixes

- Read a detail's first_seen and last_seen as a calendar day ([`0c59f63`](https://github.com/vpndetection-io/sdk-dotnet/commit/0c59f635d6fca2c55af57f0ccbca0da43b4d44be))

## 6.3.0 - 2026-11-22

### Features

- Re-pin the spec to 2026.11.22, every public type kept as it was ([`df51f86`](https://github.com/vpndetection-io/sdk-dotnet/commit/df51f86a1b72b5a13725345d36e5f9632118fbd9))
- Read whether a bot uses an address, and whose: IsBot and Bot ([`2f3d11c`](https://github.com/vpndetection-io/sdk-dotnet/commit/2f3d11ca6f2bd7aa22b8af5effae494fa7de69a6))

### Fixes

- Refuse an answer missing the AS's country or RPKI status, as the API always sends them ([`52c6646`](https://github.com/vpndetection-io/sdk-dotnet/commit/52c6646b0b17e1086f06ff1f0c2702e3d4695292))

## 6.2.2 - 2026-11-21

### Fixes

- Batch: an entry that cannot be read fails only its own address, and the chunk is not sent again ([`26befdc`](https://github.com/vpndetection-io/sdk-dotnet/commit/26befdcf0d8d02c9c0534bca964d399a2b537520))

## 6.2.1 - 2026-11-20

### Fixes

- Let a block condition name an answer's new members ([`4856beb`](https://github.com/vpndetection-io/sdk-dotnet/commit/4856beb72e6f87e40b7b03b3ff96b0930ae8a334))

## 6.2.0 - 2026-11-20

### Features

- Re-pin the spec to 2026.11.20 and regenerate ([`c0d955c`](https://github.com/vpndetection-io/sdk-dotnet/commit/c0d955c465988abdf15196cebabbe0e2a7f04249))
- Read the anycast, network, service, company and abuse members of an answer ([`e4bec96`](https://github.com/vpndetection-io/sdk-dotnet/commit/e4bec969839278a01565e472c0120fd2d04bcf24))
- Name the SDK in every request's User-Agent ([`ceb3d11`](https://github.com/vpndetection-io/sdk-dotnet/commit/ceb3d1116ccd5d1d9b7cf02f9b362dfd15d7ea12))

### Fixes

- Cache a spent trial's or a reached cap's answer for a minute at most ([`ab212ad`](https://github.com/vpndetection-io/sdk-dotnet/commit/ab212ad0c3ed37a54165d8dfc5cb4e070463fb21))

## 6.1.1 - 2026-11-19

### Fixes

- Re-pin the spec to 2026.11.18: a key over plain HTTP is refused ([`f928f89`](https://github.com/vpndetection-io/sdk-dotnet/commit/f928f8966f943952ffd9a75ba66794ed83a4fd0c))

## 6.1.0 - 2026-11-18

### Features

- Read cap_reached past a paid plan's overage cap, and re-pin the spec ([`7e0082d`](https://github.com/vpndetection-io/sdk-dotnet/commit/7e0082d436a0a4370471c121ff5a13c752bab50e))

## 6.0.0 - 2026-11-17

### Breaking changes

- Read a tier, standing, license type, format or outcome the API adds ([`c30b9dc`](https://github.com/vpndetection-io/sdk-dotnet/commit/c30b9dcd2316ad70929b0e789cdfc55d7b38884f))

## 5.15.0 - 2026-11-16

### Features

- Read the plan's name, what to show beside the key you compare ([`2aecadc`](https://github.com/vpndetection-io/sdk-dotnet/commit/2aecadcfad4c66ba7e2f20b8de145a06e7a0a273))

### Fixes

- Re-pin the spec to 2026.11.15: Asn.Number is a long, so any AS number reads ([`5cac587`](https://github.com/vpndetection-io/sdk-dotnet/commit/5cac587f967286472edc8696a4affbe94045ae5c))

## 5.14.1 - 2026-11-15

### Fixes

- Keep a refusal's own message, an entitlement's and either envelope's ([`8899a47`](https://github.com/vpndetection-io/sdk-dotnet/commit/8899a470008b624112d963ab213e6e79932d770c))

## 5.14.0 - 2026-11-15

### Features

- Re-pin the spec to 2026.11.14: is_bogon on every answer, and provider_name beside each provider ([`ba2999d`](https://github.com/vpndetection-io/sdk-dotnet/commit/ba2999d4d9f69d1570ba7a75cb6a7d7c37fba44a))

### Fixes

- Say that a batch request of one address is answered as its lookup ([`bcc7b0c`](https://github.com/vpndetection-io/sdk-dotnet/commit/bcc7b0cdbcab678a7673e53c6637ce7e3d6145df))
- Re-pin the spec to 2026.11.12: plainer words on the 401 and the batch rate limit ([`ccb299f`](https://github.com/vpndetection-io/sdk-dotnet/commit/ccb299fa9bb8b9f884929e0c622e683b70621c0d))

## 5.13.2 - 2026-11-11

### Fixes

- Say Unlimited, the free plan, never the Unlimited tier, and re-pin the spec ([`a4d8099`](https://github.com/vpndetection-io/sdk-dotnet/commit/a4d80992f345bf7663dc3fa4ca1ee8eb48404d80))

## 5.13.1 - 2026-11-11

### Fixes

- Say the free plan's daily trial, never a trial key, and re-pin the spec ([`1c9e067`](https://github.com/vpndetection-io/sdk-dotnet/commit/1c9e0672b8030cbda6fc251996c9d883bfbc7d99))

## 5.13.0 - 2026-11-11

### Features

- Add TrialExpired for a trial key's answers, and re-pin the spec ([`018955f`](https://github.com/vpndetection-io/sdk-dotnet/commit/018955fb9091a583ee071a8334d5b78fed92c1d9))

## 5.12.2 - 2026-11-11

### Fixes

- Name the Unlimited tier and its terms, and re-pin the spec ([`d8ae66d`](https://github.com/vpndetection-io/sdk-dotnet/commit/d8ae66d21fc133f4c9872889c70aa9d5c74e61d4))

## 5.12.1 - 2026-11-11

### Fixes

- Re-pin the spec's 2026.11.11 rebuild: plainer words on lookups without a key ([`20a7c5a`](https://github.com/vpndetection-io/sdk-dotnet/commit/20a7c5abca9435425e95877458c379fc1074d5e1))

## 5.12.0 - 2026-11-11

### Features

- Re-pin the spec to 2026.11.11: a lookup without a key answers more ([`44282ec`](https://github.com/vpndetection-io/sdk-dotnet/commit/44282ec4dfaf4add182043fb6d5264c0843aa618))

## 5.11.1 - 2026-11-11

### Fixes

- Read Retry-After as the server sent it, not as .NET reformats it ([`8717f83`](https://github.com/vpndetection-io/sdk-dotnet/commit/8717f8326170572a55dc64b77a7e7f84d1917e91))
- Refuse an OAuth answer whose list holds a null ([`04c4bdd`](https://github.com/vpndetection-io/sdk-dotnet/commit/04c4bddf7d541fcd3988b2652f0a5f98a3272a7c))
- Re-pin the spec to 2026.11.10: a plainer datacenter proxy description ([`aac113b`](https://github.com/vpndetection-io/sdk-dotnet/commit/aac113b142ec92fd0ae638d46adc5f7b1b2c30d3))
- Re-pin the spec to 2026.11.08: plainer endpoint descriptions ([`1c5fd98`](https://github.com/vpndetection-io/sdk-dotnet/commit/1c5fd981d7d6a13a68997beb9a82b927904b92c3))

## 5.11.0 - 2026-11-07

### Features

- Download the build a database.updated webhook names ([`fa85154`](https://github.com/vpndetection-io/sdk-dotnet/commit/fa85154b75f97ebe568f5e501ce2d67c2efc1af9))

## 5.10.3 - 2026-11-06

### Fixes

- End the device poll at its deadline without asking again ([`617e91c`](https://github.com/vpndetection-io/sdk-dotnet/commit/617e91ca80dfc06375ecd35257aae95dc1a3eb23))

## 5.10.2 - 2026-10-29

### Fixes

- Read enums by name and dates in ASCII digits alone ([`bc015ca`](https://github.com/vpndetection-io/sdk-dotnet/commit/bc015ca1c8d260300c23c6557cf55fb6bade66c7))

## 5.10.1 - 2026-10-26

### Fixes

- Re-pin the spec to 2026.10.25: Retry-After on myip's 429 ([`ee8e2f1`](https://github.com/vpndetection-io/sdk-dotnet/commit/ee8e2f1ba16cbf5ac43ea3e12485b3ee1549c34f))

## 5.10.0 - 2026-10-25

### Features

- Add Oauth.RegisterAsync, dynamic client registration ([`5d494a8`](https://github.com/vpndetection-io/sdk-dotnet/commit/5d494a8e0de8fa1ecaa86998313f7a5a8bdb87e2))

### Fixes

- Match a block condition on Location and Asn ([`462e731`](https://github.com/vpndetection-io/sdk-dotnet/commit/462e731864c71205cff961ff09fada269a18555a))
- Refuse dates outside RFC 3339, forbidden nulls and negative retries ([`8713574`](https://github.com/vpndetection-io/sdk-dotnet/commit/8713574e537396479a370a38695161b386487e71))

## 5.9.0 - 2026-10-20

### Features

- Add Location and Asn to lookup results, a bogon's included ([`f0f4bb3`](https://github.com/vpndetection-io/sdk-dotnet/commit/f0f4bb3217127df756dacf15842991b62e0594a3))
- Read Open on databases and downloads, and mark vpn.method deprecated ([`84d1060`](https://github.com/vpndetection-io/sdk-dotnet/commit/84d10602a669025b48c722bd0591667b5877be7e))

## 5.8.0 - 2026-10-20

### Fixes

- Re-pin the spec to 2026.10.19: client_id_issued_at is 64-bit ([`4d0ebba`](https://github.com/vpndetection-io/sdk-dotnet/commit/4d0ebba3aa82e4d3c2d5fd48cd6100a3323818dc))

## 5.7.0 - 2026-10-19

### Features

- Re-pin the spec to 2026.10.18: num_ports and num_proxies in the pubproxy detail ([`e3ad914`](https://github.com/vpndetection-io/sdk-dotnet/commit/e3ad9142b6c9b4e8539e0635582dbfa3af67196f))

## 5.6.0 - 2026-10-18

### Features

- Re-pin the spec to 2026.10.18: IsPubproxy and the pubproxy detail ([`880c876`](https://github.com/vpndetection-io/sdk-dotnet/commit/880c87671f946f0d4704de8e5bb0c6f317536609))

## 5.5.0 - 2026-10-17

### Features

- Re-pin the spec to 2026.10.16: dynamic client registration ([`8fdb3ab`](https://github.com/vpndetection-io/sdk-dotnet/commit/8fdb3ab06195f376ed2e13fdc26dabae5ca30820))

### Fixes

- Say the three proxy flags are Scale and above ([`e5850dd`](https://github.com/vpndetection-io/sdk-dotnet/commit/e5850dde37b8f149a78f9241e81bcfe11a1bb81f))

## 5.4.4 - 2026-10-16

### Fixes

- Re-pin the spec to 2026.10.15: descriptions in US spelling ([`a001729`](https://github.com/vpndetection-io/sdk-dotnet/commit/a00172967d44ee22ab5c284c502259ecbd29e70f))
- Refuse an API key holding a character outside ASCII where it is set ([`9cd26b2`](https://github.com/vpndetection-io/sdk-dotnet/commit/9cd26b27ba53f55fc67eeb3dbb4df3c38e1bcda4))

## 5.4.3 - 2026-10-13

### Fixes

- Retry an OAuth answer the call cannot read where retries apply ([`933941f`](https://github.com/vpndetection-io/sdk-dotnet/commit/933941f0deb193f71919d45196de4084371c4377))

## 5.4.2 - 2026-10-13

### Fixes

- Read Retry-After as digits or an RFC 9110 date in GMT ([`5fbeb44`](https://github.com/vpndetection-io/sdk-dotnet/commit/5fbeb441081506740830ef026b933037b31bc8b0))
- Retry an answer the call cannot read, carrying its status ([`95fbc76`](https://github.com/vpndetection-io/sdk-dotnet/commit/95fbc76b6d26df32760785bf3bd39c9d7fbafd7b))
- Trim the API key, and refuse one holding a control character ([`103f87d`](https://github.com/vpndetection-io/sdk-dotnet/commit/103f87d67d95d3d7798e7afee5d0fae82961f609))

## 5.4.1 - 2026-10-10

### Fixes

- Re-pin the spec to 2026.10.09: rotating a key needs apikeys.reveal ([`03e5312`](https://github.com/vpndetection-io/sdk-dotnet/commit/03e5312892a49b6176d552abc3622b95b27149e3))

## 5.4.0 - 2026-10-05

### Features

- Add the authorization code sign-in, with PKCE ([`d41abea`](https://github.com/vpndetection-io/sdk-dotnet/commit/d41abea3e51b06d123e370588f2f40dc53eef3a5))

## 5.3.3 - 2026-10-04

### Fixes

- Re-pin the spec to 2026.10.03: metadata needs no license ([`d9b2173`](https://github.com/vpndetection-io/sdk-dotnet/commit/d9b217393e9c7761692488694ba871cba6c19a7b))

## 5.3.2 - 2026-09-30

### Fixes

- Share one request per address among concurrent lookups and batches ([`ce16e52`](https://github.com/vpndetection-io/sdk-dotnet/commit/ce16e52214d5e273db534fcaae5fd2d8acda96b5))
- Reserve DownloadBytesAsync's array as the bytes arrive ([`5ca028a`](https://github.com/vpndetection-io/sdk-dotnet/commit/5ca028a06651cde190e5ad11ec2610999a92d91b))

## 5.3.1 - 2026-09-29

### Fixes

- Judge an IPv4-mapped address as the IPv4 address it carries ([`2256c07`](https://github.com/vpndetection-io/sdk-dotnet/commit/2256c0784011a55a6260cf0681716e0b00b2c638))
- Recognize 26 more reserved ranges as bogons, as the API does ([`9215a9d`](https://github.com/vpndetection-io/sdk-dotnet/commit/9215a9df4d6ff2a7a18bd1c1a0dbf487a46ef327))

## 5.3.0 - 2026-09-27

### Features

- Re-pin the spec to 2026.09.26, adding ClientIdMetadataDocumentSupported ([`bc36bc0`](https://github.com/vpndetection-io/sdk-dotnet/commit/bc36bc0aaf02487d1b7879374cad2a1e61b43af7))

## 5.2.4 - 2026-09-23

### Fixes

- End the poll's sleep at its deadline, and pin each required member ([`bedd356`](https://github.com/vpndetection-io/sdk-dotnet/commit/bedd35684902409ff407d9d7d00f41376a488552))
