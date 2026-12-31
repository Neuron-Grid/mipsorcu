# mipsorcu-cli (利用者向けクライアント)

管理用の `mipsorcu` と独立した実行ファイル。サーバーの
`/v1` HTTP API に利用者 JWT だけを送る。DB 接続、暗号鍵、署名鍵、
管理用設定の読み込みは行わない。既存のサーバーと管理 CLI は変更しない。

## 現在の範囲

```sh
cargo build --locked -p mipsorcu-cli
mipsorcu-cli --help
mipsorcu-cli get <secret-uuid>
mipsorcu-cli get --alias <alias>
mipsorcu-cli create --classification confidential --device-id dev-machine < secret-file
mipsorcu-cli rotate <secret-uuid> --device-id dev-machine < secret-file
```

- `MIPSORCU_SERVER_URL`: 信頼するサーバーのルート URL。
  HTTPS を使用する。開発用の数値ループバックだけ HTTP を許す。
- `MIPSORCU_USER_JWT`: 利用者のアクセストークン。サーバー設定や
  service role key は入力しない。CLI はトークンをファイルへ保存しない。
- `get` の標準出力は current version の平文バイト列。JSON、改行などを
  付加しない。標準出力をログ・履歴・永続ファイルへ不用意に流さないこと。
  エラー時は非ゼロで終了する。
- alias 指定では owner scope の解決 API が返した canonical UUID に対して
  取得を行う。alias の解決と取得は別リクエストであり、同時変更に対する
  原子的な alias 取得ではない。

- `create` / `rotate` は端末ではない標準入力から最大 512 KiB の平文を
  バイト単位で読み込み、改行を削除しない。コマンドライン引数や
  環境変数に平文を渡さない。入力ファイルを作る必要はなく、パイプも利用できる。
  stdout には成功時のみ `secret_id`・`version`・`secret_version_id` の JSON
  を出力する。登録は version 1、更新は指定 UUID と version 2 以上を照合する。
- サーバー側で書込み済みでも応答が失われる可能性があるため、書込み結果を
  確認できない場合は再試行せず、既存の管理手順で状態を確認する。
  受領情報の出力に失敗した場合も同様。
  入力バッファの消去を試みる一方、HTTP/TLS 内部バッファ等の完全な
  メモリ消去までは保証しない。

HTTP のリダイレクト、プロキシ自動設定、リトライを無効にする。
サーバーの TLS 証明書の検証を無効にするオプションは用意しない。
異常な状態コード、過大な応答、期待した UUID と異なる応答、形式が
不正な応答は採用しない。秘密の入る標準出力は明示的な取得コマンドだけに用いる。

この初期段階ではログイン・トークンの発行／保存、alias 管理、
子プロセスへの環境変数注入は未実装。実サービス相手の通信試験は未実施。
管理用バイナリの運用手順は従来どおり。

## 検証

```sh
cargo fmt --all -- --check
cargo clippy --locked -p mipsorcu-cli --all-targets --all-features -- -D warnings
cargo test --locked -p mipsorcu-cli
```

合成 JWT と loopback の偽サーバーを使用する。実際の資格情報、実 DB、
外部サーバーは不要。ワークスペースの既定対象は既存本体とクライアントの
両方であり、Orchestrator は従来同様に独立した Cargo プロジェクト。
