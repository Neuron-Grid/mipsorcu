# E2E scripts

起動済みの mipsorcu server に対して、seed なしの代表シナリオを実行する bash スクリプトです。secret 作成 → alias 作成 → alias 経由の rotation → alias 経由の復号 → 監査・台帳の確認 → `auditor verify` の順に確認します。

## 前提

- server が起動し、`/health` が `up`、`/ready` が `ready` であること
- 台帳の署名鍵（`MIPSORCU_SIGNATURE_KEY_VERSION`、既定 `1`）が `active` であること
- 通常の利用者の JWT と、`mipsorcu_roles` に `auditor` を含む利用者の JWT を用意していること
- コマンド: `bash`, `curl`, `jq`, `xxd`, `shasum`。container モードでは `docker`、host モードでは `PATH` 上の `mipsorcu`

## 環境変数

| 変数 | 必須 | 既定値 | 内容 |
|---|---|---|---|
| `MIPSORCU_JWT` | 必須 | なし | secret と alias の操作に使う利用者の JWT |
| `MIPSORCU_AUDITOR_JWT` | 必須 | なし | `/audit/v1` の読み取りに使う auditor の JWT |
| `MIPSORCU_BASE_URL` | 任意 | `http://127.0.0.1:3000` | server の URL |
| `MIPSORCU_E2E_MODE` | 任意 | `container` | `container`（`docker compose exec -T mipsorcu mipsorcu ...` で CLI を実行）または `host`（`mipsorcu ...`） |
| `MIPSORCU_E2E_STATE_DIR` | 任意 | `/tmp/mipsorcu-e2e-state` | 手順間で ID などを受け渡すディレクトリ（`STATE_DIR` も互換名として読む） |
| `MIPSORCU_SIGNATURE_KEY_VERSION` | 任意 | `1` | 確認する署名鍵の version |
| `MIPSORCU_AUDIT_UI_BASE_URL` | 任意 | なし | 設定すると container モードで audit-ui への疎通も確認する |

JWT はファイル・ログ・チケットに保存しないでください。スクリプトは固定のテスト用平文を使い、復号結果はハッシュで照合します。

`request_json` を使う API 要求は接続を 5 秒、要求全体を 30 秒で打ち切ります。応答の一時ファイルは通常終了時と通信失敗時に削除しますが、強制終了時の削除は保証されません。応答サイズの上限は設けていません。

## 実行

source repo のルートで実行します。

```sh
export MIPSORCU_JWT="<owner_jwt>"
export MIPSORCU_AUDITOR_JWT="<auditor_jwt>"
bash "scripts/e2e/run-all.sh"
```

成功すると終了コード 0 で `===== E2E PASSED =====` を出力します。state ディレクトリは残ります。

個別に実行する場合も、`00-precheck.sh` から順に実行してください（`00` が state ディレクトリを初期化します）。

| スクリプト | 内容 |
|---|---|
| `00-precheck.sh` | 依存コマンド、`/health`・`/ready`、署名鍵の状態を確認し、state を初期化する |
| `01-create-secret.sh` | `POST /v1/secrets` で secret を作成する |
| `02-create-alias.sh` | alias を作成する |
| `03-rotate-by-alias.sh` | alias を指定して rotation する |
| `04-decrypt-current.sh` | alias を指定して復号し、平文のハッシュを照合する |
| `05-verify-audit.sh` | `/audit/v1/audit-events` で `encrypt_create`・`secret_alias_create`・`encrypt_rotate`・`decrypt` を確認する |
| `06-verify-ledger.sh` | `/audit/v1/ledger-entries` で `secret_created`・`secret_version_created`・`secret_decrypted` と、sequence の連続性・署名の形式を確認する |
| `07-auditor-verify.sh` | `mipsorcu auditor verify` が `valid: true` かつ `checked_count > 0` を返すことを確認する |

API と CLI の仕様は docs repo の `reference/http-api.md` と `reference/cli.md`、テスト全体は `development/testing.md` を参照してください。

## 使い捨て環境での製品 E2E

`disposable.py` は、既存の E2E シナリオを使い捨ての PostgreSQL・PostgREST・製品 runner で実行します。実行前に Linux 上で、この checkout の `mipsorcu` バイナリをビルドします。

```sh
cargo build --locked --bin mipsorcu
cargo build --locked -p mipsorcu-cli
python3 -B "scripts/e2e/disposable.py" --binary "target/debug/mipsorcu" --cli-binary "target/debug/mipsorcu-cli" --pull-images
```

CI と同じ `--cli-binary` 指定では、既存の API E2E の後に実クライアントの認証・登録・取得・更新・alias 操作・環境変数の受け渡しを同じ隔離環境で検証し、CLI が作成した secret の監査・署名台帳も既存スクリプトで再検証します。指定しない場合は従来の API E2E のみです。合成資格情報とテスト用平文はログに出力しません。

必要なのは Linux ELF をビルドできる Rust toolchain、Python 3.10 以降、OpenSSL、Docker CLI と、ローカル Unix socket で接続する Docker Engine です。リモート Docker context や `DOCKER_HOST` などの接続 override がある環境では実行できません。

`--pull-images` を付けると、digest で固定した PostgreSQL、Supabase Auth、PostgREST、Debian のイメージを取得します。省略時はこれらのイメージがローカルに必要です。依存 crate がローカルにない場合、`cargo build` は設定済みの registry から取得します。E2E 用ツールのイメージを作る際は、ビルドキャッシュにないパッケージを Debian の公開 apt リポジトリから取得します。

製品 E2E の container は `network none` と PostgreSQL の network namespace を使い、アプリ、PostgREST、認証 gateway を loopback にだけ bind します。実行時の外部 network route はありません。ホストの環境変数、Docker socket、production の DB やデータは test container に渡しません。入力 mount は read-only です。通常の終了経路では test 用の一時ファイル、container、image を削除します。強制終了後の cleanup は保証しません。

使い捨て DB には Supabase Auth のマイグレーションを適用し、PostgREST が渡す JWT の claims を `auth.uid()` で参照できるようにします。認証にはテスト内で生成した JWT と JWKS を使います。最初の ledger 公開鍵は製品バイナリで導出します。CI と同じ `--cli-binary` 指定では、製品の `signature-key bootstrap-plan --format sql` が生成した公開鍵のみの SQL を新規の使い捨て DB に適用し、service role による拒否、owner role による登録、同じ SQL の再実行拒否、公開鍵・有効状態と空の台帳を独立に照合した後で API と CLI を検証します。CLI を指定しない従来の API E2E と障害注入では、既存の owner role による登録方法を維持します。本番 DB に SQL を適用する検査ではありません。

同じ CLI 指定では、既存の書き込みサーバーを停止した後に、テスト内で生成した旧・新 KEK で管理 CLI の start → 最大2件ずつの rewrap-v02 → complete を実行します。DB の全 version 行を前後で比較し、wrapped_dek と2つの鍵 version 以外が不変であること、旧鍵の残存0件、監査・署名台帳の対応と全チェーンの検証、および新鍵だけのサーバーからの合成値の復号を確認します。実運用の鍵や DB は使用しません。

管理用 scheduler recovery-status も同じ使い捨て PostgreSQL / PostgREST に対して実行します。実行記録なし、有効な lease、lease 解放後も started のままの3状態を観測し、元の実行世代と予定時刻の一致、一般利用者の読み取り拒否、監査・台帳・run/lease の不変、保留解除・再実行が許可されないことを確認します。

管理用保留解除の実際の entry point も、必須 Disposable E2E のクライアント付き実行で同じ使い捨て DB に接続して検証します。単独で再検証する場合は以下を実行します（固定イメージを事前に用意済みなら `--pull-images` は不要です）。

```bash
cargo build --locked --bin mipsorcu
python3 -B scripts/e2e/disposable.py --binary target/debug/mipsorcu --scheduler-settlement
```

専用のループバック Gateway においてのみ、対象の2ジョブのうち hash-chain 検証は実署名付き完了記録の後の状態確定 RPC を拒否し、signature 検証は完了監査・台帳の同時追記 RPC を拒否します。他ジョブの取得はその専用試験でのみ遮断します。実 server が生成した scope・実行所有者・世代で本物の保留を作り、server 生存中の解除拒否、停止後の署名・証明一致、証跡不足・scope 不在・確認引数不在での拒否、正しい一度だけの解除、通常 JWT の直接 RPC 拒否、旧 slot の取得拒否、実 auditor CLI による新しい台帳署名検証を確認します。最後に独立 SQL で run / audit / ledger の状態および対象外の保留維持を突合します。故障注入コードは通常の server / 本番にはありません。実機・外部通信・本番認証情報は使いません。

1580 以後は実際の開始監査IDが署名済み解除 payload に結合していることも独立 SQL で突合します。四半期2 reminder のみの拡張は、現在時刻を変更せずに任意の日付で本番 server の予定枠を起動できないため、固定予定枠での Rust scheduler/署名付きRPC合成試験と実隔離DBの pgTAP を別に実行します。日付依存の実server起動資格はこれらの対照だけでは証明しません。

`secret_versions` と `secrets` は二つの外部キーで結ばれています。読み取り時に `secret_versions_secret_id_fkey` を指定し、PostgREST の結合先を固定します。所有者による復号まで確認してください。結合が正しくても、暗号化に使った作成時刻と DB から取得した時刻が異なると、復号時の AAD 認証に失敗します。

## 使い捨て環境での障害注入

同じ Linux バイナリで、障害注入シナリオ 01〜09 を実行できます。

```sh
python3 -B "scripts/e2e/disposable.py" --binary "target/debug/mipsorcu" --pull-images --failure-injection-auth
python3 -B "scripts/e2e/disposable.py" --binary "target/debug/mipsorcu" --pull-images --failure-injection-outage
python3 -B "scripts/e2e/disposable.py" --binary "target/debug/mipsorcu" --pull-images --failure-injection-audit
python3 -B "scripts/e2e/disposable.py" --binary "target/debug/mipsorcu" --pull-images --failure-injection-readonly-fallback
python3 -B "scripts/e2e/disposable.py" --binary "target/debug/mipsorcu" --pull-images --failure-injection-inactive-key
python3 -B "scripts/e2e/disposable.py" --binary "target/debug/mipsorcu" --pull-images --failure-injection-ledger
python3 -B "scripts/e2e/disposable.py" --binary "target/debug/mipsorcu" --pull-images --failure-injection-auditor-boundary
```

runner は owner、別ユーザー、auditor の JWT を生成し、拒否応答に対応する監査イベントを `request_id` で照合します。シナリオごとに実行結果を表示し、1 件でも失敗すれば終了コード 1 を返します。

シナリオ 05 は使い捨ての PostgREST コンテナを停止し、PostgreSQL と製品サーバーが動いたまま `/ready` が HTTP 503 を返すことを確認します。停止中の作成と復号は HTTP 502、PostgREST の再起動後は `/ready` が HTTP 200、作成が HTTP 201 になることを検証します。

シナリオ 06 はテスト用ゲートウェイから監査追記 RPC に HTTP 503 を返します。不正 JWT への 401 応答に対応する監査イベントが、ローカルで `pending`、RPC の復旧後に `sent` となり、PostgreSQL に 1 件だけ保存されることを確認します。

シナリオ 07 は、ゲートウェイで作成 RPC と失敗監査 RPC を拒否し、ローカル退避ファイルを書き込み不可にします。要求 ID で両 RPC の拒否と `both_failed` 診断を照合し、シークレット・バージョン・監査・台帳に対象レコードが残らないことを確認します。障害解除後に新しいシークレットを作成できることも検証します。

07 の復号検証では、正常時に所有者が復号できることを確かめてから、復号成功の監査・台帳 RPC を拒否します。HTTP 502 の応答に平文が含まれず、監査と台帳に成功記録が残らず、復旧後に同じシークレットを復号できることを確認します。

シナリオ 08 は、登録済みの鍵とは別の鍵バージョンを指定して起動を試みます。製品が専用のエラーコードを出して終了したことを確認し、元の有効な鍵で起動してシークレットを作成します。

シナリオ 09 は製品 API で作成した署名付き台帳の先頭 1 件を `auditor verify` で検証します。テスト用ゲートウェイが読み取り応答の署名だけを置き換えたときに、CLI が `signature_invalid` と該当するシーケンス番号を返します。元の応答に戻し、検証が再び成功することまで確認します。

`--failure-injection-auditor-boundary` は本体の監査 API 9 経路で認証と権限、書き込みメソッドの拒否、機密情報の非公開、バックエンドの RPC と監査記録を検証します。audit-ui の開発中止に伴い、外部 UI の guard を確認するシナリオ 10 のみを 2026-12-31 に必須検査から除外しました（廃止・未実施）。本体の監査 API 境界検査と他の障害注入検査は引き続き必須です。

## CI の結果を確認する

CI のジョブ名・実行順序は [CI workflow](../../.github/workflows/ci.yml) を参照してください。比較には対象コミット SHA と同じ run の結果を使い、別の run の合格を流用しないでください。

| 確認する箇所 | 判定 |
|---|---|
| `Supabase validation` の `Start local Supabase` | 起動失敗時は `Report Supabase DB port diagnostics` のコンテナ状態・54322 番の待ち受けを確認します。DB 検証が skip なら未実施です。待ち受けプロセス名を取得できない場合もあるため、診断だけで競合元を断定しません。 |
| `Supabase validation` の `bash scripts/check-core.sh db` | 起動後に実行された pgTAP の結果を確認します。起動成功だけでは DB 検証合格ではありません。 |
| `Disposable failure injection` の `Prepare fixed failure-injection images` | イメージ取得制限などで失敗した場合、後続のシナリオは skip となり未実施です。製品の検証失敗とも合格とも判定しません。 |
| `Disposable failure injection` の `Report retired audit-ui scenario 10 (not run)` | 廃止・未実施の通知のみです。UI guard の合格を意味しません。過去の run の判定は変更しません。 |
| `Disposable E2E` の実行ステップ | 使い捨ての製品 E2E の結果を確認します。障害注入とは別の検証です。 |
| `cargo-vet` | `safe-to-run` の監査不足のみ警告として扱います。ジョブ成功は監査合格を意味しないため JSON の結論と警告を確認します。違反の衝突、ツール異常、例外登録は失敗です。 |
| `Required validation result` | 必須ジョブすべてが成功したときだけ合格します。未実施・失敗を合格に置き換えません。 |

起動失敗や取得制限が解消した場合も、対象の run で実際に試験が完了したことを確認してください。診断のために別のジョブのコンテナを停止したり、固定イメージや必須検査を省略したりする必要はありません。

## audit-ui の guard（廃止・未実施）

以下は旧検査の記録です。現在の CI では実行しません。旧スクリプトと安全条件は履歴参照用として維持します。

シナリオ 10 は audit-ui の固定コミットから guard と `src/` だけを取り出し、一時コンテナで実行します。元の状態で成功すること、POST を示すテストファイルを追加すると所定の診断を出して失敗すること、削除後に再び成功することを確認します。実行中のネットワークは遮断されます。

source repo のルートで実行します。audit-ui が隣の `../mipsorcu-audit-ui` にない環境では、`MIPSORCU_AUDIT_UI_REPO_DIR` に checkout のパスを指定してください。その checkout にコミット `110336572a7baf1f9558246b005bc71d209b548f` が必要です。

```sh
docker pull "docker.io/oven/bun@sha256:1d22548f177f4ff38e0c15baa3c2c46c6c2060ba2d1bc573bb4720b407548f1d"
MIPSORCU_FAILURE_INJECTION_ALLOWED=1 bash "scripts/failure-injection/10-audit-ui-write-guard.sh"
```

### Explicit auxiliary ledger activation scenario

The opt-in `--auxiliary-activation` mode is separate from the default E2E suite.
Run it only with a previously built matching Linux server binary and locally
available pinned disposable images:

```sh
python3 scripts/e2e/disposable.py --binary target/release/mipsorcu --auxiliary-activation
```

The test uses the existing owned, non-public network/container boundary and
fresh synthetic keys/users. It creates an inactive global prefix and stops the
writer, independently observes the expected owner DB head, obtains the real
signed operator plan through the CLI, checks its exact public SQL and pin,
executes it only against the owned disposable DB as its owner, rejects an
unpinned writer of the same binary version, then exercises active user writes,
retention purges, decrypt and an independent full auxiliary auditor CLI. The
final owner SQL checks old history unchanged, exact post-activation coverage
and the auditor's chain/head counts. Test resources are cleaned by the existing
harness. This is not an authorization to execute any production activation.


### 混在形式の旧鍵退役資格（明示 opt-in、1700 以降）

既存の標準 E2E と CI では実行しません。隔離 Docker テスト環境の容量、
固定イメージ、同一ソースの Linux バイナリを確認したうえで運用者が実行します。

```sh
cargo build --locked --release --bin mipsorcu --example disposable_legacy_fixture
python3 scripts/e2e/disposable.py --binary target/release/mipsorcu \
  --mixed-rotation --mixed-fixture-binary target/release/examples/disposable_legacy_fixture
```

このモードは既存の loopback-only / 非root / 固定イメージ / 専用 DB の
境界を使用します。実資格情報・実鍵・本番データ・外部サービスは使用しません。
Rust example は合成旧鍵で3世代の旧形式を生成し、実 API で v0.2 行を追加します。
合成の非current行だけを一時的に破損させ、実 CLI の完了拒否、移行失敗 marker と
残数、v0.2 rewrap、元の合成 ciphertext 復元後の明示 retry-failed、
全世代の変換と保持、署名付き完了を照合します。
旧鍵を渡さない新規 server process で current の復号、非current/別所有者の
ユーザー読取り拒否、実 restore sample と integrity check、独立 ledger 署名検証を
確認します。テスト専用 example 内でのみ生成済み4世代の既知合成値を
新鍵でオフライン照合し、出力は照合件数だけです。ユーザーや本番の
非current復号機能は追加しません。旧 list/apply と残る移行/v0.2 RPC の
実効 ACL が退役前の契約と一致することを確認します。1720 以降はこの
専用 DB に限り、独立確認した head・署名済み完了・公開鍵で読み取り計画を
生成し、owner SQL を独立に再構成して同一専用 DB で実行します。
両旧 RPC の実効 ACL ゼロ、他 RPC 権限・業務データ不変、同じ計画の再実行拒否、
旧 CLI の無通信拒否、移行 dry-run の成功を照合します。標準 E2E では
実行せず、本番退役・実鍵削除の認可にはなりません。

### Explicit active business recovery (qualification only)

This additional mode is not part of the default suite. Build the pinned
Linux product and legacy example, and the separate library test executable:

```sh
cargo build --locked --release --bin mipsorcu --example disposable_legacy_fixture
cargo test --locked --lib --no-run --message-format=json
# Select the single compiler-artifact executable with profile.test=true and
# target.name=mipsorcu from the JSON output (not a library or production binary).
python3 scripts/e2e/disposable.py --binary target/release/mipsorcu \
  --scheduler-business-recovery \
  --mixed-fixture-binary target/release/examples/disposable_legacy_fixture \
  --scheduler-fixture-binary /absolute/path/to/the/selected/libtest/executable
```

The owned network-none runner seeds three generated legacy rows before
activation, uses the existing actual owner activation plan, and checks the
exact synthetic workset before invoking one ignored Linux-only libtest.
The test directly executes the linked daily migration and quarterly restore
business bodies against the isolated database at explicit synthetic slots;
it does not start or force the natural scheduler, change the clock, contact
an external backend, or expose a production fixture command. Successful
business receipts, completion signatures and durable ACKs are real. The
test leaves the two runs held and exits, then the separate product CLI
checks missing ACK refusal, exact operator settlement, ordinary-role
denial, replay rejection and active auxiliary verification. The outer
harness independently checks the DB workset and the canonical SHA3 manifest.
This does not establish production scheduling, real backup restoration,
provider delivery, or migration of any user data.
