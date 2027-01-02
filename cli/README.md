# mipsorcu-cli (利用者向けクライアント)

管理用の `mipsorcu` と独立した実行ファイル。サーバーの
`/v1` HTTP API に利用者 JWT だけを送る。DB 接続、暗号鍵、署名鍵、
管理用設定の読み込みは行わない。既存のサーバーと管理 CLI は変更しない。

## 現在の範囲

```sh
cargo build --locked -p mipsorcu-cli
mipsorcu-cli --help
mipsorcu-cli status
mipsorcu-cli auth check
mipsorcu-cli get <secret-uuid>
mipsorcu-cli get --alias <alias>
mipsorcu-cli create --classification confidential --device-id dev-machine < secret-file
mipsorcu-cli rotate <secret-uuid> --device-id dev-machine < secret-file
mipsorcu-cli run --env API_KEY=alias:app-key -- /absolute/path/to/app
mipsorcu-cli alias list
mipsorcu-cli alias list --limit 25 --offset 25
mipsorcu-cli alias create <secret-uuid> <alias>
mipsorcu-cli alias rename <alias-uuid> <alias>
mipsorcu-cli alias delete <alias-uuid> --confirm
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

- Unix の `run` は `--env NAME=<canonical UUID>` または
  `--env NAME=alias:<alias>` を複数指定し、すべての取得と値の検査が
  成功してから、`--` 後の絶対パスの実行ファイルを直接起動する。
  環境変数名は英大文字・数字・下線（先頭は英大文字または下線）、
  128 バイト以内、重複と `MIPSORCU_` 接頭辞は禁止。最大16個、
  値は NUL を含まない UTF-8、各32 KiB・名前等を含む合計128 KiB以内。
  OS の引数・環境サイズ上限を超えて起動に失敗する場合もある。
- 子プロセスは親の環境を継承しない。CLI の利用者JWTやその他の親の
  環境変数は引き継がず、指定された名前と取得済みの値のみ設定する。
  複数のシークレットの取得は原子的スナップショットではない。
  一つでも取得や検査に失敗した場合はアプリを起動しない。
  通常の終了コードを返し、シグナル終了は非ゼロで扱う。
- `run` は信頼するアプリに秘密を渡すための機能であり、サンドボックス
  ではない。アプリが秘密をログ等に出力しないこと、環境変数名がアプリに
  とって適切であることを確認する。環境は同じ利用者や管理者の観測対象に
  なり得る。メモリや子プロセス環境の完全な消去、秘密の二次転送の防止は
  保証しない。シェルによる引数の展開や環境ファイルの書込みは行わない。
  Windows の `run` は未対応。

- `alias list` は所有者スコープの既存一覧 API から一ページだけ取得する。
  既定は limit=100、offset=0。指定時は両方を明示し、limit は1〜1000、
  offset は0〜2147483647。応答のページ指定・件数・UUID・alias の形式と
  重複を検査し、正常な応答だけを JSON として出力する。
  alias 名や ID は機密性のあるメタデータとして扱い、ログへ不用意に流さない。
  ページ間の同時変更を固定する機能や自動全件取得はない。

- `alias create` はシークレット UUID に対して一つの alias を登録する。
  `alias rename` と `alias delete` は一覧に表示された alias UUID を指定する。
  `delete` は alias だけを削除し、シークレットは削除しない。
  誤操作を避けるため `--confirm` を明示する。
  名前は1〜128バイトの英数字・下線・ハイフン、UUIDとして解釈できる名前は不可。
  alias 名はコマンド履歴等で観測され得るため、秘密値を名前に使用しない。
- 作成は HTTP 201 と指定シークレット UUID、変更は HTTP 200 と指定 alias UUID
  を照合して受領情報だけを JSON 出力する。名前自体はサーバーから返らない。
  削除は HTTP 204 で成功、stdout は空（サーバーから ID や受領票は返らない）。
  応答を失った場合、失敗と断定して再試行せず、一覧で状態を再確認する。

- `status` は設定されたサーバーの既存 `GET /ready` を一度だけ確認する。
  JWT は読み込まず送信もしない。HTTP 200 と ready、または HTTP 503 と
  not_ready の整合性・必要な4項目の型を検査し、妥当な応答だけ JSON 出力する。
  終了コードは準備完了0、準備未完了1、通信・応答等のエラー2。
  これはサーバーの readiness の申告であり、利用者の認可、秘密の取得可否、
  監査・すべてのシステム機能の正常性を証明するものではない。

HTTP のリダイレクト、プロキシ自動設定、リトライを無効にする。
サーバーの TLS 証明書の検証を無効にするオプションは用意しない。
異常な状態コード、過大な応答、期待した UUID と異なる応答、形式が
不正な応答は採用しない。CLI 自身は明示的な取得コマンドだけでシークレットの平文を標準出力へ書く。

`auth check` は指定された利用者 JWT で所有者スコープの一覧 API を
一ページ（limit=1、offset=0）要求し、厳密に検証した応答を受け取れた場合に
`authenticated` だけを出力する。alias やシークレットの内容、JWT は出力しない。
認証・通信エラーや不正な応答は非ゼロ終了とする。この検査はその一回の結果であり、
JWT の将来の有効性、全操作の認可、特定のシークレットへのアクセスを保証しない。

利用者 JWT は既存の認証基盤から取得して渡す。この初期段階ではログイン・トークンの発行／保存は未実装。実サービス相手の通信試験は未実施。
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
