# mipsorcu

秘密情報を SBC（Single Board Computer）上で暗号化してから外部データベースへ保存する、自己ホスト型の秘密情報管理システムです。鍵・平文・認可判断・台帳署名を SBC に閉じ込め、データベース側が侵害されても平文を復元できない構成を採ります。操作は監査イベントとして記録し、SHA3-256 と Ed25519 による署名付き台帳で改ざんを検出できます。

- **Status**: 最新リリースは v0.1.0（ベータ）。`develop` では v0.2.0 を開発中です（[リリースの位置付け](docs/release/scope.md)）
- **License**: Apache License 2.0

## 特徴

- **信頼境界の集約**: Master Key（KEK）、DEK、alias 鍵、台帳の署名鍵、認可判断は SBC 内だけで扱います。
- **エンベロープ暗号化**: secret の version ごとに DEK を生成して XChaCha20-Poly1305 で暗号化し、DEK を KEK で wrap して保存します。
- **書き込み経路の限定**: DB への書き込みは SBC が呼ぶ用途別の RPC だけです。RLS と権限設定でクライアントの直接書き込みを拒否します。
- **監査と台帳**: `audit_events` を監査の正本とし、署名付きの hash chain で改ざんを検出します。月次 digest を外部 archive（S3 Object Lock）と RFC 3161 timestamping で保全できます。
- **fail-close**: 認可・暗号・監査・必須の台帳記録の失敗を成功として扱いません。SIEM などの副次連携の失敗は主要な操作へ伝播させません。
- **read-only の監査 API**: `/audit/v1` を提供します。外部監査コンソール `mipsorcu-audit-ui` の開発は中止しました。本体の監査 API の境界検査は継続します。

## 構成

```text
Client ──(Bearer JWT)──▶ mipsorcu（SBC） ─┬─ RLS 付き SELECT / 用途別 RPC ──▶ Supabase（PostgreSQL + Auth）
                                            └─ SIEM / webhook / S3 / TSA（任意）
Auditor ──▶ mipsorcu /audit/v1（read-only）
```

| 技術 | 内容 |
|---|---|
| server | Rust（axum、RustCrypto） |
| DB・認証 | Supabase（PostgreSQL 17、Auth、RLS、RPC） |
| 監査 API | `/audit/v1`（外部監査 UI は開発中止） |
| 実行環境 | Docker Compose、Raspberry Pi 4 相当の SBC、Tailscale などの private network |

```text
mipsorcu/
├── src/                  # Rust server と管理 CLI
├── cli/                  # 利用者向け独立クライアント（初期実装）
├── supabase/
│   ├── migrations/       # スキーマ・RLS・RPC（0100〜1460）
│   └── tests/            # pgTAP
├── tests/                # Rust の integration / unit テスト
├── scripts/              # E2E、障害注入、security check
├── compose.yaml
├── Dockerfile
├── .env.example
└── docs/                 # 文書（独立した Git repo）
```

## クイックスタート（ローカル開発）

前提: Docker / Docker Compose、Supabase CLI 2.122.1（CI と同じ固定版）、事前に生成した鍵（Master Key、alias 鍵 2 本、台帳の署名鍵。いずれも 32 byte の hex）。

```sh
# 1. ローカルの Supabase を起動し、migration を適用する（ローカル DB のデータは消えます）
supabase start
supabase db reset

# 2. 環境変数を用意する
cp ".env.example" ".env"
# .env の値を実値に置き換える

# 3. 新規 DB の初回署名鍵を登録する（既存 DB では実行しない）
docker compose build
docker compose run --rm --no-deps mipsorcu signature-key public-key --format json
# 実行前に公開鍵 fingerprint・設定鍵の版・対象 DB の初期状態を運用者が確認する。
docker compose run --rm --no-deps mipsorcu signature-key bootstrap --key-version 1

# 4. 初回登録と設定の一致を確認し、server を起動する
docker compose run --rm --no-deps mipsorcu signature-key public-key --format json
# 設定した version・fingerprint と DB の status（active）を照合する。
# 既存の署名鍵が登録済みであれば 3 の初期化を実行しない。
docker compose up -d
curl -fsS "http://127.0.0.1:3000/ready"
```

- server は起動時に、設定した台帳の署名鍵が DB 上で `active` であることを確認し、満たさなければ終了します。
- `signature-key bootstrap --key-version <n>` は明示的な初回登録専用です。設定鍵と版が一致し、鍵表と台帳が空で global head が genesis の場合に限り、公開鍵登録・有効化、2 件の監査イベント、自己署名した global v1 台帳 2 件を一つの RPC/トランザクションで保存します。旧 `bootstrap-plan` は廃止され、SQL は生成しません。応答不明時には再実行せず、既存公開鍵と署名台帳を照合してください。通常起動時の有効鍵確認と初回以外の lifecycle CLI は維持されます。
- `.env` の Supabase URL と JWKS URL には、container 内から到達できる値を設定してください（container 内の `127.0.0.1` はホストではありません）。
- `.env` と `./mipsorcu-data`（永続化ディレクトリ）には秘密値が含まれます。version 管理に含めないでください。

詳細は [デプロイ](docs/operations/deployment.md) と [環境変数](docs/reference/configuration.md) を参照してください。

## Master Key / KEK 更新（管理 CLI）

v0.2 の KEK 更新では新旧鍵を同時に保持し、書込み側を新しい
active key version に切り替えてから管理 CLI を使用します。旧形式は
`key-rotation --migrate-envelope` で移行します。v0.2 の `rewrap-v02`
は既存の DEK を新しい active KEK へ再ラップし、秘密値の ciphertext、
nonce、AAD、version ID は変更しません。更新対象の元の wrapped DEK と
両方の version を DB でも照合し、監査イベント・署名台帳の追加と一つの
トランザクションで確定します。migration 1530 の適用が必要です。

- 新旧の key version を明示し、`--batch-limit` は 1〜1000。移行中は
  旧鍵を削除せず、旧鍵での新規書込みが発生しない運用にしてください。
- `key-rotation status --key-version <old>` の remaining_count は両形式の
  合計です。形式別の空バッチは全体の完了を意味しません。
- `key-rotation complete` は全世代の旧鍵依存が0件であり、全鍵 version
  の envelope 形式、必須列、v0.2 の key_version / kek_version の一致が
  正しい場合のみ、成功監査と署名済み台帳 entry を同一トランザクションで
  追加します（migration 1700）。移行失敗で残る旧鍵依存行も数えます。
  署名なしの旧3引数完了 RPC は廃止されます。CLI は既に署名済み引数を
  渡すため同じコマンドを使えます。秘密値の認証復号・復元性はこの判定とは
  別です。
- 完了は writer を停止した運用手順で実行し、旧鍵での追加書込みが
  発生しないことを別途確かめます。異常応答・競合時は自動再試行せず、
  保存状態と監査記録を確認してから再開します。CLI は鍵ファイルを
  削除しません。旧鍵を外した再起動後の獲得・復号・整合性・署名検証、
  復元手順の検証は運用者が隔離環境で資格確認する必要があります。

旧形式専用の `key-rotation rewrap` はこの版の SBC CLI から退役します。
旧形式の dual-path 読取りと `key-rotation --migrate-envelope` は維持します。
migration 1720 の適用だけでは旧 list/apply RPC の実行権を取り消しません。
実環境で次の資格を完了した運用者が明示的に DB owner の既存接続で実行します。

1. 全 writer を停止し、全世代の移行および署名付き完了を確認します。旧鍵なしの
   再起動・current の認証復号、復元、整合性、台帳署名検証を隔離環境で確認します。
2. 独立経路で固定した署名公開鍵 registry、対象 DB の global head と
   完了 entry ID を使用して、SBC で読み取り専用の計画を生成します。

   `mipsorcu key-rotation retirement-plan --old-key-version <old> --new-key-version <new> --expected-global-sequence <seq> --expected-global-hash <hash> --completion-entry-id <uuid> --format json`

   全局台帳の署名・連鎖と選択した完了 entry、全世代の旧鍵依存、
   旧形式残存、移行失敗、形式不整合、実効 RPC 権限を照合します。補助 chain
   有効時は独立 pin と全補助履歴も照合します。計画は deployment digest
   に結び付けられ、独立登録済み active SBC 鍵で署名します。DB 更新、旧鍵の
   削除、退役の承認は行いません。
3. 運用者が実ターゲット・同版切替・署名済み計画の完全性を確認し、出力の
   owner SQL を同じ対象の DB owner 接続で明示的に実行します。SQL は状態を
   ロックして再照合し、両旧 RPC の権限取消を一つのトランザクションで行い、
   残る移行 RPC の権限を確認します。不一致時は中断し、自動再実行しません。
   DB owner が署名済み計画を判断・確認する信頼境界であり、SQL 自体は
   SBC の Ed25519 署名を暗号検証する実装ではありません。計画と receipt を
   運用記録として保持してください。
4. 同版 DB とバイナリを切り替えます。新旧 writer の混在運用は禁止です。
   旧 RPC の権限取消後も、旧データ読取り・envelope 移行と DB legacy 互換
   書込み分岐は維持します。通常 SBC 新規 writer は v0.2 のみを使用します。
   DB owner の信頼前提は不変であり、新しい legacy 行の出現を永久に禁止する
   DB 制約や不可逆な singleton 状態を導入する機能ではありません。

## 利用者向け CLI（初期実装）

独立した `mipsorcu-cli` は利用者 JWT と既存 HTTP API だけを使います。現時点では current secret の取得（UUID または alias）、標準入力からの登録・更新、Unixでの明示的な環境変数注入によるアプリ起動、エイリアスの一覧・作成・名前変更・削除、接続先の readiness 確認、既存の利用者 JWT が所有者スコープの API で受け入れられることの確認を提供します。使用方法と制約は [CLI の README](cli/README.md) を参照してください。

新規 alias の登録・名前変更では、UUID と解釈できる名前をサーバー側でも拒否します。既存の alias は API の一覧・明示的な alias 解決と ID 指定による名前変更・削除で扱えます。

`mipsorcu archive send` は保存済み package の一致を確認して再利用します。不一致は上書きせず失敗とし、未保存の場合だけ PUT と再照合を行います。本番 S3 では対象 prefix の読み取り・書き込み権限、未保存を 404 と識別するための `s3:ListBucket`、Object Lock の保持設定に必要な権限、および条件付き PUT による競合時の上書き拒否が必要です。403 は未保存扱いにしません。Object Lock 付き PUT は同じ送信バイトに対する SHA-256 チェックサムを Base64 で付け、SigV4 署名対象に含めます。

`mipsorcu timestamping verify` は月次 digest の署名・台帳範囲、保存 token の message imprint、同月の署名済み `digest_timestamped` 記録にある token の SHA3-256 ハッシュを照合します。記録の欠損・不一致は合格にしません。旧版の `source_event_id` が NULL の記録も署名が正しければ照合できます。既存の公開鍵レジストリと読み取り RPC を前提とします。RFC 3161 provider は取得時とオフライン検証時の両方で TSA の CMS 署名・署名済み属性・証明書チェーンを検証します。

### RFC 3161 TSA の独立信頼設定

`MIPSORCU_TIMESTAMPING_PROVIDER=rfc3161` では、通常の TLS 証明書検証とは別に、運用者が信頼できる経路から取得・照合した TSA 専用 CA の DER 証明書ファイルを `MIPSORCU_TSA_TRUST_ANCHOR_FILES` にカンマ区切りで明示します（最大 16 件、各 64 KiB）。SBC から読み取り専用で参照し、token 内の証明書や OS/TLS の trust store を暗黙に信頼アンカーとしては使用しません。複数 URL の fallback と既存 token の検証では同じ設定済み CA 集合を用います。過去の署名を検証するときは適切な旧 CA 証明書も維持してください。

- PKIStatus、SHA3-256 message imprint、取得要求の CSPRNG nonce を照合し、CMS の単一 signer、content-type、message-digest、SigningCertificateV2、署名、独立した信頼アンカーへの証明書チェーン、署名の genTime 時点の証明書有効期間および署名者の critical な timestamping 専用 EKU を検証します。保存済み token では署名済み nonce の存在とアプリケーション形式、および署名済み台帳への結び付けを確認します。取得時 nonce の独立した再照合は元の要求を保存していないため行いません。
- 対応 profile は DER、SHA-2 の CMS RSA PKCS#1 v1.5 / ECDSA、単一証明書識別子を持つ SigningCertificateV2 です。SHA-1 ESS、RSA-PSS、未対応の署名・属性制約、追加の signer、署名のない旧 token は拒否します。既存 ASN.1 parser の genTime 形式制約（秒単位）があります。公開 TSA の SHA3-256 imprint 対応・実際の相互運用は別途確認が必要です。
- CRL/OCSP による証明書の失効状態確認は未実装です。上記の検証は署名・チェーンと TSA が署名した時刻の主張を照合するもので、失効状態や TSA の実際の時刻精度・法的保証までは証明しません。設定が不正、署名・属性・証明書が不一致、または署名のない保存済み token は成功扱いしません。不正な既存 token を黙って置換しません。

SBC 管理用の `mipsorcu scheduler recovery-status --job <job_name> --format json` は migration 1540 の読み取り専用 RPC から、DB 時刻に対応する run と lease の状態を表示します。期限切れ・解放済みの lease は旧プロセス停止や外部副作用の証明ではありません。`reconciliation_required` の場合は旧プロセス、実行世代、監査・署名付き台帳、必要な外部保存先を照合してください。このコマンドは保留解除、再実行、DB 更新を行いません。

`mipsorcu scheduler recovery-evidence --job <job_name> --format json` は migration 1560 から現在保留中の実行枠の完了候補を取得し、監査識別子、実行枠・所有者・世代、署名済み payload と観測した台帳 head までのハッシュ連鎖・署名を照合します。複数候補、旧形式、時刻や実行枠の不一致、履歴の取得不足を根拠に解除しません。旧プロセス停止や外部副作用の確認はこの読取機能の対象外であり、`release_authorized` と `retry_authorized` は常に false です。

### 監査付き保留解除 (単一 SBC / Unix)

`monthly_hash_chain_verify`、`monthly_signature_verify`、`quarterly_signing_key_review_reminder`、`quarterly_auditor_privilege_review_reminder` の成功記録と、以下の追加条件を満たす `monthly_digest_generate` 、`monthly_archive_upload`、`monthly_timestamping_obtain`、`quarterly_restore_drill_reminder`、`daily_envelope_lazy_migration` のみが対象です。四半期の2 reminder は監査のみを行い、鍵や権限を変更せず、自動補完も行いません。その他の job は外部副作用を独立確認できないため保留を維持します。従来のランダム owner の run も解除できません。

管理者は、SBC 上の排他ロックが有効な永続ローカルファイルシステム（NFS 等の共有 FS は対象外）の専用 0700 ディレクトリ下の絶対パスを `MIPSORCU_SCHEDULER_RECOVERY_SCOPE` に固定し、server と管理 CLI に同じ環境変数を渡します。server の初回起動時には 0600 の32バイト乱数ファイルを作成して同期し、以後は同一ファイルに排他ロックを保持して実行します。ファイルの内容・実体・権限を検査し、job・UTC slot と結び付けて owner を導出します。内容を出力しません。このファイルをコピー・削除・交換してはならず、ディレクトリの所有者・祖先・ファイルシステムを信頼できるホスト管理者が維持することが前提です。異なるホスト、異なる scope、旧 owner、破損したファイルからの保留解除はできません。scope 未設定なら月次S3 uploadは保留され、その他のjobは従来の通常実行のみです。

server を停止した状態で `mipsorcu scheduler recovery-settle --job <job_name> --format json --confirm` を実行します。排他 scope が取れない、owner が一致しない、署名済み完了証跡が欠落・不一致・複数、同一実行枠の開始監査が1件でない、矛盾する失敗・追加完了監査、開始時刻と完了監査の不一致、現在の台帳 head または run が変化した場合は解除しません。migration 1580 では取得した開始監査IDを新しい署名付き解除記録に含め、同じ開始監査をDB内で再照合します。旧署名記録の検証は維持しますが、開始監査IDのない旧writerからの新規解除は拒否します。認証された SBC 管理 CLI が署名とホスト停止を検証し、service_role 専用の migration 1570/1580 RPC が現在の保留中 run と唯一の完了記録を再照合してから、署名付き `scheduler_job_reconciled` 監査・台帳と status=completed を同一 DB transaction で更新します。DB はホストのロックや署名秘密鍵を持たず、この検証済み管理 CLI と service_role の保護を既存の信頼境界とします。応答が不明の場合に自動再試行せず recovery-status で状態を確認します。旧 slot は再実行されず、後続の slot の実行条件だけが回復します。

矛盾する失敗監査は DB 上の監査正本を確認します。さらに migration 1590 では、同じ scope の専用ディレクトリ内で実行ごとの 0600 の2ファイルを新規確保し、その実体と実行識別子を結合する ACK binding を完了台帳と監査に署名付きで記録します。正常な新規 append の受領証明が検証できた場合に限り、受領内容を同期して commit marker を同期します。この地点以後は run 状態の更新が失敗しても同じ run の失敗監査を生成しません。応答喪失や誤った受領証明では marker を確定せず、DB に成功記録が存在しても保留が続きます。marker の準備・同期に失敗しても通常実行の成功を妨げませんが、後の保留解除はできません。旧署名記録の読み取りは維持し、ACK binding のない旧 run/旧 writer は新規解除対象外です。scope ファイルと同様、marker をコピー・削除・交換しないでください。ホスト管理者と専用ローカルファイルシステムを信頼する前提です。本番運用資格は別途確認が必要です。

`monthly_digest_generate` は migration 1640 以後、対象月の唯一の署名済み digest が確認でき、完了受領の ACK と業務監査・台帳の正規参照が一致する run に限って追加の保留解除対象になります。既存 digest の再利用を「その run が digest を生成した」とは扱いません。再検証では read-only の月次 digest 全範囲検証・global 台帳・業務監査参照を照合し、DB の同一 transaction でその唯一性と対象月の範囲・識別子を再確認します。TSA・移行・復元試験・SIEM は引き続き対象外で、旧 run や ACK/参照が不足する場合も保留を維持します。

`monthly_archive_upload` は migration 1660 以後、AWS general-purpose S3 の標準 HTTPS endpoint、COMPLIANCE、有効な保持期限、上書き禁止、運用者が独立確認した12桁AWS bucket owner ID（`MIPSORCU_ARCHIVE_S3_RECOVERY_EXPECTED_BUCKET_OWNER`）をすべて満たす限定経路を追加します。月次S3 schedulerではこれらの条件と上記の永続scopeが必須です。未設定・非対応S3互換・GOVERNANCE・権限不足は保留され、旧送信経路へfallbackしません。manual archive CLI、local_dummy、他jobは既存挙動のままです。既存の保存先受領を確認するため、成功監査と署名済業務台帳のexact request/ledger ID、対象月、digest hash、決定的object key、同一保存先/VersionId/packageのhash、保持期限を完了署名とACKに結び付けます。復旧CLIは同じbucket ownerを署名したread-only GETで、現在の同一versionの正確なpackageと元のCOMPLIANCE保持期間が有効であることを確認し、署名済global chain・DB照合を経て解除します。PUT・再送・旧slot実行はしません。VersionIdやowner IDそのもの、資格情報は台帳に保存しません。追加確認に必要な `s3:GetObjectRetention` は運用者が別途判断してください。S3互換一般の復旧資格と実際のAWS本番接続は未検証です。これは受領済みversionの事実を検証するもので、将来の最新versionやprovider障害の不在を永続保証するものではありません。

月次S3の永続キューは同じscope親の専用0700ローカルファイルシステムを利用し、正規署名済みdigest package、対象月、独立固定宛先、実行枠・owner・世代・request IDを0600の新規月別journalへ永続化します。送信前の読取失敗のみ、同じlive leaseで有界再確認します。AWS `NoSuchKey`（404）の正規応答のみ新規送信候補とし、`NoSuchBucket`、403、delete marker、その他不明応答は保留。条件付き単回PUTはjournalへ送信意図をsyncし、独立scope確認とDB leaseのowner/世代・有効期限を更新確認してから実行します（S3とDBは原子的な1取引ではありません）。成功または412でも同一bytes/有効COMPLIANCE保持のreadbackを成功条件とし、不明結果・停止・lease喪失・再起動から自動再送しません。既存journalは再開権限にならず、旧Pendingも自動移行しません。journalやscopeを削除して再送しないでください。業務監査と署名台帳の既存同一txおよび保留解除の独立ACK要件も維持されます。運用切替は旧worker停止・保留枠の既存証拠確認・専用永続scope/独立owner ID/対象AWS権限の確認後に行うこと。権限不足を避けるための新規付与は運用者の判断を必要とし、実AWS接続・運用資格は未検証です。

`monthly_timestamping_obtain` は migration 1680 以後、上記と同等のAWS保存先条件を満たす、既に保存された RFC3161 token（64KiB以下）の限定復旧経路です。通常のTSA発行と保存処理は変更せず、成功した業務台帳・監査と一意request・対象月・署名済digest・token hash・決定的 `timestamping/YYYY-MM/token.tsr`・同一version/保存先・独立CA集合のdigestを完了署名とACKに拘束します。解除時に追加のTSA通信やPUTを行わず、同じversionのread-only GET・独立CAの完全オフライン検証・元の保持期限の有効性・DB/署名/停止証明をすべて再確認します。dummy、不明、旧証跡、CA集合変更、非対応S3互換、権限不足は保留。TSAの実サービスやAWSへの実接続、本番での自然slotは未検証です。

`quarterly_restore_drill_reminder` は migration 1710 以後、そのrunの成功したSBC内current ciphertextサンプル復号検査に限ります。成功監査・署名済み `restore_test_completed` のexact request/ledger/hash、サンプル件数、全件成功・失敗0、空なら正規の `no_current_secret_versions`、時系列と独立DB照合、完了ACKと旧プロセス停止をすべて要求します。実バックアップ復元・将来の復号可能性・SIEM配信成否を証明するものではありません。sampleの再取得や再復号、SIEM再送は保留解除から行いません。旧runや証拠不足の場合は保留を維持します。

`daily_envelope_lazy_migration` は migration 1730 以後、永続scope付き新runの各成功batchをexact job/slot/owner/generationと連続ordinalに拘束する限定解除を追加します。既存のバッチ処理・max_batches設定・通常operator CLIは維持し、復旧資格は最大20件、選択=全件成功、失敗0、独立確認できる全署名済みreceiptと当該実行時に捕捉したreceiptの一致のみです。正規scalar manifestとSHA3-256 bindingを完了署名/ACKへ含め、DBは同一tx内で全typed行を独立抽出しmanifestを完全照合します。DBで新規hash方式を使わず、secret/version row ID・暗号文は監査に追加しません。資格上限超・証拠不足・旧runは保留し、通常業務成功は変更しません。0 batchは実bodyの選択/成功/失敗0と空manifestの一致を要求します。全legacy移行完了は主張せず、旧slotの移行再実行はしません。




## テスト

CI と同じ Rust 1.95.0 を使用し、リポジトリのルートで実行します。Rust の検証は `Cargo.lock` を維持したまま実行します。

```sh
# CI と同じ Rust の検証
bash scripts/check-core.sh rust

# ローカルの Supabase が起動している場合のみ
bash scripts/check-core.sh db
```

`rust` は fmt、Clippy（全 target・全 feature、警告をエラー扱い）、locked のテストを順に実行します。テストは `RUST_TEST_THREADS` を指定しない場合、既定で直列実行（1 thread）です。DB 検証はローカルの Supabase 専用です。本番 DB に対して実行しないでください。CI は `supabase/config.toml` の `[inbucket]` 設定を維持しているため Supabase CLI 2.122.1 を使用しています。設定を移行するまでは同じ版を使ってください。

E2E は [scripts/e2e/README.md](scripts/e2e/README.md)、その他のテストは [テスト](docs/development/testing.md) を参照してください。

## Orchestrator の開発状態

`orchestrator/` は開発中の自動化のための別 crate です。本体の運用状態とは区別します。

- `run` / `resume` は現時点では本番実行に接続していません。現行の [preflight](orchestrator/src/run_preflight.rs) は資格情報、DB、GitHub、provider へのアクセス前に実行を拒否します。
- NTS 収集器の検査は [観測・検証契約](orchestrator/vendor/chrony/socket-identity.md) に記載しています。ソースや合成データの検査に成功しても、実機資格の取得・時刻の信頼・実行認可を意味しません。
- 開発環境での CI と、対象 Linux ホストでの実機資格・実モデル検証は別の段階です。CI の合格だけでは本番で実行可能と判断しません。

## ドキュメント

`docs/` は独立した Git repository です。source repo の clone には含まれません。

| 文書 | 内容 |
|---|---|
| [docs/README.md](docs/README.md) | 索引と文書の規約 |
| [docs/overview.md](docs/overview.md) | システム概要 |
| [docs/reference/http-api.md](docs/reference/http-api.md) | HTTP API |
| [docs/reference/cli.md](docs/reference/cli.md) | CLI |
| [docs/operations/runbook.md](docs/operations/runbook.md) | 運用手順 |
| [docs/release/known-limitations.md](docs/release/known-limitations.md) | 既知の制約 |

## 貢献

設計上の契約を変える変更は ADR で決定してから実装します。コミットは Conventional Commits 形式です（[変更管理](docs/development/change-management.md)）。

## ライセンス

Apache License 2.0

### Auxiliary ledger deployment boundary

The auxiliary ledger cutover preserves the existing global v1 canonical payload,
all old ledger entries, and monthly digest semantics. It does **not** support
mixing a pre-1650 writer binary with a post-1650 database: the additional nullable
receipt columns change RPC response shape even when auxiliary writes are inactive.
Stop all old writers before a coordinated same-version database/binary deployment;
rolling mixed-version writers are not supported. No migration or live activation
is authorized merely by enabling the operator pin below.

`MIPSORCU_AUXILIARY_ACTIVATION_PIN` is an optional, independent operator declaration
(JSON schema `mipsorcu.ledger.auxiliary.operator-pin.v1`). It contains
`deployment_url` (exact configured Supabase URL), `activation_digest`,
`prior_global_sequence_no`, `prior_global_entry_hash`, `signature_key_version`,
and `public_key`. Hashes and the public key are canonical lowercase hex. Absence
preserves legacy inactive behavior; a present malformed declaration fails config
loading. All writers use the same factory and a declared pin never falls back to
legacy signing if the active snapshot is unavailable or inconsistent. The pin
contains public verification material, not a private signing key. The operator
must provision the expected evidence independently of the database. After the
1690 migration, only the existing DB owner can execute the activation operation;
the writer role receives only the read-only snapshot grant. The migration itself
never activates or inserts a history row.

`mipsorcu auditor verify-auxiliary --chain-type <secret|audit|restore_integrity|key_rotation> --chain-id <id> --format json`
requires the activation pin and a separately provisioned
`MIPSORCU_AUXILIARY_VERIFICATION_KEYS` declaration (schema
`mipsorcu.ledger.auxiliary.operator-keys.v1`, exact `deployment_url`, `keys`
array of `{signature_key_version, public_key}` in strictly increasing version
order). Supply trusted public material for every retained global signature
version, not a list inferred only from the database being verified. The audit
checks the **entire** global history and all post-activation auxiliary sets and
heads; the selected chain changes only the reported count/head. An absent
auxiliary chain is explicitly reported as `chain_present: false` with its
empty genesis; this does not assert the existence of a secret. Reads are
paginated (64 records) and bounded to 1,000,000 global entries and 100,000
auxiliary heads. Larger histories fail closed rather than truncate. A changing
summary during observation is inconclusive and must be run again explicitly.
No activation or mutation is performed by this command.

### Explicit auxiliary activation (operator-controlled)

Apply the matching 1690 migration and same-version binaries only in a controlled
maintenance window, with all old and concurrent writers stopped. Migration
application alone does not activate anything. Provision the independent
`MIPSORCU_AUXILIARY_VERIFICATION_KEYS` declaration beforehand; it can be present
without an activation pin for planning, but the verifier still requires both.
Use the separately confirmed expected global sequence/hash (not a head chosen
only by the current DB response) and the configured SBC signing key:

```text
mipsorcu auxiliary activation-plan --expected-global-sequence <n> --expected-global-hash <64-lower-hex> --format json
```

The command verifies the full prior ledger with the independent registry,
checks the currently active registered public key and stable inactive summary,
then signs and verifies the boundary. It emits only public material, the
operator pin and a single exact SQL statement; it does not execute SQL. The
existing trusted database owner is responsible for reviewing and executing
those exact signed bytes, not an application credential. SQL independently
checks structural fields, registered active key, exact prior head under the
global append lock, and an empty auxiliary state. The SBC handles Ed25519 and
canonical SHA3 verification; the database does not claim cryptographic
verification. There is no application permission to activate, repeat activation
or rewrite history. Keep per-deployment signing/verification keys independent.
After controlled activation, provision the returned verified operator pin on
all writers and independent registry on the auditor, restart only same-version
writers, and verify the complete history. A missing or contradictory pin fails
closed; activation is not an opportunity to fall back to legacy-only writes.
Production application of this procedure requires separate operator authorization.
