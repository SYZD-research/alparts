# 通話の鍵プロトコル 2 と端末識別の版 2 に伴う再検証 — 2026-11-30

基準は `deps/security-updates-2026-11` のコミット `236ae7d` に、[ADR 0016](../docs/adr/0016-per-call-keys-without-rsa.md) の変更と依存関係の更新を加えた作業ツリーです。

## 変えたもの

- 実装：`packages/client/src/services/voice-frame-keys.ts`（通話用の鍵の署名確認、文脈に束縛した包み）、`packages/server/src/websocket/voice.handler.ts`（参加時の通話用の鍵と署名確認）。
- ハーネス：[voice-keys-harness.mts](./conformance/voice-keys-harness.mts)。包みを「通話用の鍵と文脈」に対する記号的なものにし、サーバーが A に C の鍵として自分の鍵を見せる選択肢（`substituteCallKey`）、性質 KC、対照 `no-call-key-check` を加えた。[service-audit.mts](./conformance/service-audit.mts) の端末は版 2 の識別を登録する。
- モデル：[m8_voice.py](./m8_voice.py) に M8k の構成 1 つ、KC、KC-ctl、M8c の VE2-later と VE2-later-ctl を加えた。M8a には、`voice:join` に増えた await（通話用の鍵の署名確認。認可の前にあり、モデルが扱う状態を読まず変えない）が「要求が遅れて始まるのと同じ」であることを注記した。この注記は M8 の実行後に加えたコメントだけの変更。

## 結果

| 検査 | 結果 |
| --- | --- |
| `python3 formal-model/run.py M8` | **PASS 47 / LIMIT 5 / FINDING 0 / MODEL-GAP 0 / VACUOUS 0**。M8k は 8 構成で計 4,090,454 状態。以前からの 7 構成は計 3,976,339 状態で、2026-10-26 の記録と同数。新しい構成（サーバーが自分の鍵を C の鍵として見せる）は 114,115 状態で、KC が成り立つ |
| M8k の対照 KC-ctl（署名を確かめない） | 違反を再現（`c joins` → `tell a that c joined` で A が鍵をサーバーの鍵へ包む）。ほかの対照 7 件も以前どおり違反を再現 |
| 実サービス照合（service-audit.mts、PostgreSQL 16.16 と SeaweedFS 4.52 の使い捨て環境、依存関係の更新後） | 36 成功 / 反例 0。更新前の依存関係と PostgreSQL 16.15 でも同じ |
| サーバーの統合テスト（同じ環境、依存関係の更新後） | `test:integration` 27 件、`test:account-security` 29 件とも成功。マイグレーションの 2 回適用も成功 |
| SFU 通話の実メディア照合（voice-sfu-e2e.mts、実 mediasoup と Chromium headless shell、Playwright 1.65.1 の同梱版） | **3 成功 / 反例 3**。通話は成立し、新しい鍵の配送で全員が互いの音声を聞ける（VE2-e2e-audio、VK-e2e-attribution、VK-e2e-replay）。VE2-e2e-ciphertext、VK-e2e-join、VK-e2e-leave は「転送されたペイロードが SFrame の暗号文でない」。**変更前のコード（236ae7d）を同じ Chromium で実行しても同じ 3 件が出る**ので、今回の変更によるものではない。原因（ハーネスの RTP の読み方がこの Chromium に合わないのか、実際に暗号化されないフレームがあるのか）は調べていない |
| 検証器の回帰テスト（Z3 5.4.1） | 36 件成功 |
| 単体テスト | クライアント 566 件、サーバー 250 件（1 件は以前からのスキップ） |

## 実施していないもの

- 実メディア照合の反例 3 件の原因調査（上の表）。以前の記録（6 成功）は別の版の Chromium によるもので、Chromium 140 は `RTCRtpScriptTransform` を持たず参加できない。
- ほかのモデル。変更したコードを写しているのは M8 だけで、M4s が写す `passkey.service.ts` は方式の一覧だけが変わった。M4T（Tamarin）と Quint 版は実行環境がない。
- 結果の JSON と対象ソースの SHA-256 の記録は作っていない。
