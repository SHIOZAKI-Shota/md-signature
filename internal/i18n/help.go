package i18n

// English help lives in the command definitions; these replace it (keys: short./long./example.<command path>, flag.<command path> --<name>)
var help = map[Lang]map[string]string{JA: helpJA}

func Help(key string) (string, bool) {
	s, ok := help[current][key]
	return s, ok
}

func HelpKeys(l Lang) []string {
	out := make([]string, 0, len(help[l]))
	for k := range help[l] {
		out = append(out, k)
	}
	return out
}

const noDescriptionsJA = "補完候補の説明を表示しない"

var helpJA = map[string]string{
	// --- mdsig
	"short.mdsig": "Markdown 文書に埋め込む追記型の署名",
	"long.mdsig": `mdsig は、Markdown ファイルに埋め込まれた md-signature ブロックの署名と検証を行います。
端末で引数を付けずに実行すると、対話形式のメニューを表示します。

メッセージとヘルプの言語は --lang、MDSIG_LANG、LANG の順に決定します。
形式の仕様と解説：https://mdsig.dev/`,
	"example.mdsig": `  mdsig sign README.md -s github.com/alice    # GitHub に登録した SSH 鍵で署名
  mdsig verify README.md                      # すべての署名を検証
  mdsig inspect README.md                     # ネットワークを使用せずにブロックを表示
  mdsig completion zsh --help                 # Tab 補完の設定方法を表示`,
	"flag.mdsig --lang": "表示言語：en または ja",

	// --- sign
	"short.sign": "Markdown ファイルに署名（署名済みのファイルには連署）",
	"long.sign": `Markdown ファイルの末尾に署名ブロックを追記します。ファイルに署名がある場合、
新しい署名はそれ以前の署名を含む全体に対して付与されます。
鍵は -k を指定しない限り ssh-agent の SSH 鍵、次に ~/.ssh/id_ed25519 を使用します。
-m pgp では gpg または --pgp-key の鍵を使用します。`,
	"example.sign": `  mdsig sign contract.md -s github.com/alice -r author
  mdsig sign contract.md -m dns -s example.com --selector 2026
  mdsig sign contract.md -m directory -s alice@example.com --tsa
  mdsig sign contract.md -m pgp -u alice@example.com
  mdsig sign contract.md -s github.com/bob --require "git-hosting:github.com/carol role=approver"`,
	"flag.sign --method":         "鍵の公開方法：git-hosting、dns、tofu、pgp、directory のいずれか",
	"flag.sign --signer":         "署名者 ID：github.com/alice、example.com、bob@laptop、alice@example.com など（必須。pgp では鍵のメールアドレスが既定）",
	"flag.sign --key":            "OpenSSH 形式の Ed25519 秘密鍵ファイル（既定：ssh-agent、次に ~/.ssh/id_ed25519）",
	"flag.sign --selector":       "dns のみ：DNS のセレクタ",
	"flag.sign --local-user":     "pgp のみ：gpg で署名に使用する鍵（フィンガープリントまたはユーザ ID。既定：gpg の既定の鍵）",
	"flag.sign --pgp-key":        "pgp のみ：gpg を使用せず直接署名する ASCII armor 形式の OpenPGP 秘密鍵ファイル",
	"flag.sign --role":           "役割：author、reviewer、approver、witness、または [a-z0-9][a-z0-9._-]* に一致する任意の語",
	"flag.sign --display-name":   "署名欄に示す自己申告の表示名（64文字以内）",
	"flag.sign --reason":         "署名の理由（自由記述）",
	"flag.sign --tsa":            "署名の後に RFC 3161 タイムスタンプの tsa ブロックを追記（URL の既定は http://ts.ssl.com。別の時刻認証局は --tsa=URL で指定）",
	"flag.sign --tsa-root":       "タイムスタンプトークンの検証で追加で信頼するルート証明書（PEM または DER のファイル。繰り返し指定可）",
	"flag.sign --stdout":         "ファイルを変更せず、署名済みの文書を stdout に出力",
	"flag.sign --embed-key":      "dns、git-hosting、directory：公開鍵もブロックに書き込み、鍵の削除後も署名を確認できるようにする（directory では既定で書き込む）",
	"flag.sign --no-embed-key":   "directory のみ：公開鍵をブロックに書き込まない",
	"flag.sign --force":          "署名ブロックの後に未署名の内容があっても、ファイル全体を新しい文書として署名",
	"flag.sign --scope":          "指定したセクションのみに署名（カンマ区切りまたは繰り返し：--scope terms,fees）",
	"flag.sign --require":        "require の値の 1行（`line`。繰り返し指定可、指定順に並べる）：<method>:<signer|pattern>[ role=…][ user_verified][ member_of=…][ pubkey=…]、step[ any=<m>]、order mode=pending|guide|strict",
	"flag.sign --resource":       "ファイル（文書からの相対パス）または https:// URL を SHA-256 で固定（繰り返し指定可）",
	"flag.sign --auto-resources": "コードフェンスの外で ![..](..) または <img src> が参照するローカル画像もすべて固定",
	"flag.sign --expires":        "有効期限：YYYY-MM-DDTHH:MM:SSZ、または 30d、12h のような現在からの期間",
	"flag.sign --revocation-url": "署名者の撤回リストの https:// URL",

	// --- verify
	"short.verify": "各ファイルの署名チェーンのすべての署名を検証",
	"long.verify": `各ファイルの署名チェーンのすべての署名を検証します。各ブロックより前の本文のハッシュ、
署名者が公開した鍵による署名、および拡張（expires、resources、撤回、require、tsa）を確認します。

終了コード：0 すべて有効、1 検証失敗、2 使用方法の誤り、
3 ネットワークエラーまたは未検査の署名あり、4 ファイルエラー、5 要求された連署が未完了`,
	"example.verify": `  mdsig verify contract.md
  mdsig verify *.md --json
  mdsig verify contract.md --offline`,
	"flag.verify --json":            "JSON の結果を stdout に出力",
	"flag.verify --quiet":           "何も出力せず、終了コードのみ返す",
	"flag.verify --offline":         "ネットワークを使用しない（tofu、ローカルのキーリングにある pgp、tsa ブロックは検証可能）",
	"flag.verify --fetch-resources": "https:// のリソースを取得してハッシュを検証（文書を検証していることがサーバに伝わる）",
	"flag.verify --no-revocation":   "撤回リストを取得しない",
	"flag.verify --no-keyring":      "pgp のみ：ローカルの gpg キーリングを参照しない（WKD とキーサーバのみ）",
	"flag.verify --accept-new-key":  "tofu のみ：保存済みの鍵と異なる鍵を受け入れ、保存済みの対応付けを置き換える",
	"flag.verify --tsa-root":        "タイムスタンプトークンの検証で追加で信頼するルート証明書（PEM または DER のファイル。繰り返し指定可）",
	"flag.verify --keyserver":       "pgp のみ：鍵を検索する https:// のキーサーバ（既定：https://keys.openpgp.org）。メールアドレスを確認するキーサーバを指定すること",
	"flag.verify --key-directory":   "directory のみ：今回の実行に限り追加で信頼する https:// の鍵ディレクトリ（繰り返し指定可。mdsig directory trust を参照）",

	// --- inspect
	"short.inspect": "署名チェーンとすべてのフィールドを表示（ネットワーク不使用）",
	"example.inspect": `  mdsig inspect contract.md
  mdsig inspect contract.md --json`,
	"flag.inspect --json": "JSON を stdout に出力",

	// --- keygen
	"short.keygen": "Ed25519 の鍵ペアを生成（OpenSSH 形式）",
	"example.keygen": `  mdsig keygen
  mdsig keygen -o ~/.ssh/mdsig_ed25519 -d example.com --selector 2026`,
	"flag.keygen --out":      "<prefix>（秘密鍵、モード 0600）と <prefix>.pub に書き込む",
	"flag.keygen --domain":   "このドメインの DNS TXT レコードも表示",
	"flag.keygen --selector": "DNS レコード名のセレクタ",

	// --- revoke
	"short.revoke": "ファイル中の自分の署名を撤回リストに追加し、リストに署名",
	"long.revoke": `<file> にある自分の署名を撤回リストに追加し、同じ方式と署名者でリストに署名します。
リストは、署名の revocation_url が示す場所で公開してください。`,
	"example.revoke": `  mdsig revoke contract.md --list revoked.md -s github.com/alice
  mdsig revoke contract.md --list revoked.md -s github.com/alice --index 2`,
	"flag.revoke --list":       "撤回リストのファイル（存在しない場合は作成。必須）",
	"flag.revoke --method":     "鍵の公開方法：git-hosting、dns、tofu、pgp、directory のいずれか",
	"flag.revoke --signer":     "撤回する署名の署名者 ID（必須。pgp では鍵のメールアドレスが既定）",
	"flag.revoke --key":        "OpenSSH 形式の Ed25519 秘密鍵ファイル（既定：ssh-agent、次に ~/.ssh/id_ed25519）",
	"flag.revoke --selector":   "dns のみ：DNS のセレクタ",
	"flag.revoke --local-user": "pgp のみ：gpg でリストの署名に使用する鍵（フィンガープリントまたはユーザ ID。既定：gpg の既定の鍵）",
	"flag.revoke --pgp-key":    "pgp のみ：gpg を使用せずリストに直接署名する ASCII armor 形式の OpenPGP 秘密鍵ファイル",
	"flag.revoke --index":      "<file> の署名 #n のみを撤回（既定：その署名者のすべての署名）",

	// --- serve
	"short.serve": "HTTP で文書を検証（POST /v1/verify、POST /v1/tsa）",
	"example.serve": `  mdsig serve
  mdsig serve --listen 127.0.0.1:8080 --allow-origin https://example.org`,
	"flag.serve --listen":          "待ち受けるアドレス（host:port）",
	"flag.serve --allow-origin":    "ブラウザから API を呼び出せる Web のオリジン（例：https://example.org。繰り返し指定可）",
	"flag.serve --offline":         "ネットワークを使用しない",
	"flag.serve --fetch-resources": "https:// のリソースを取得してハッシュを検証",
	"flag.serve --no-revocation":   "撤回リストを取得しない",
	"flag.serve --keyserver":       "pgp のみ：鍵を検索する https:// のキーサーバ（既定：https://keys.openpgp.org）",
	"flag.serve --key-directory":   "directory のみ：追加で信頼する https:// の鍵ディレクトリ（繰り返し指定可。mdsig directory trust を参照）",
	"flag.serve --tsa-root":        "タイムスタンプトークンの検証で追加で信頼するルート証明書（PEM または DER のファイル。繰り返し指定可）",

	// --- timestamp
	"short.timestamp": "以前のタイムスタンプを含むファイル全体にタイムスタンプブロックを追記（SPEC 4.6）",
	"example.timestamp": `  mdsig timestamp contract.md
  mdsig timestamp contract.md --hash sha512 --reason renewal`,
	"flag.timestamp --tsa":      "RFC 3161 時刻認証局の URL",
	"flag.timestamp --hash":     "インプリントとブロックのハッシュ：sha256、または SHA-256 より長く保つ更新には sha512",
	"flag.timestamp --reason":   "理由（自由記述）",
	"flag.timestamp --tsa-root": "タイムスタンプトークンの検証で追加で信頼するルート証明書（PEM または DER のファイル。繰り返し指定可）",
	"flag.timestamp --stdout":   "ファイルを変更せず、結果を stdout に出力",

	// --- directory
	"short.directory":              "鍵ディレクトリの管理（SPEC 4.7）",
	"short.directory trust":        "この検証者が信頼する鍵ディレクトリ",
	"short.directory trust add":    "鍵ディレクトリを信頼対象に追加",
	"short.directory trust remove": "鍵ディレクトリを信頼対象から削除",
	"short.directory trust list":   "信頼する鍵ディレクトリを表示",
	"short.directory register":     "メールアドレスに対して Ed25519 鍵を公開（メールで確認）",
	"example.directory register": `  mdsig directory register --email alice@example.com
  mdsig directory register --email alice@example.com -k ~/.ssh/mdsig_ed25519 --label laptop`,
	"flag.directory register --email":     "鍵を公開するメールアドレス（必須）",
	"flag.directory register --directory": "登録先の鍵ディレクトリ（既定：アドレスのドメインが _mdsig で指定するもの、なければ https://keys.mdsig.dev）",
	"flag.directory register --key":       "OpenSSH 形式の Ed25519 秘密鍵ファイル（既定：ssh-agent、次に ~/.ssh/id_ed25519）",
	"flag.directory register --label":     "鍵の名前。鍵ディレクトリに送信する（表示するかどうかはディレクトリによる）",
	"short.directory remove":              "鍵ディレクトリに鍵の削除を依頼（メールで確認、または --with-key で即時）",
	"example.directory remove": `  mdsig directory remove --email alice@example.com
  mdsig directory remove --email alice@example.com --with-key`,
	"flag.directory remove --email":     "鍵を削除するメールアドレス（必須）",
	"flag.directory remove --directory": "鍵ディレクトリ（既定：register と同じ）",
	"flag.directory remove --key":       "この公開鍵（base64）のみを削除（既定：アドレスのすべての鍵）",
	"flag.directory remove --with-key":  "署名に使用する鍵を、確認メールなしで即時に削除（--with-key のみ：ssh-agent、次に ~/.ssh/id_ed25519。--with-key=<file>：その OpenSSH 秘密鍵）",

	// --- known
	"short.known":            "保存済みの tofu の鍵の管理（SPEC 4.4）",
	"short.known list":       "保存済みの署名者と鍵のフィンガープリントを表示",
	"flag.known list --json": "JSON で出力",
	"short.known remove":     "署名者の保存済みの鍵を削除",

	// --- render
	"short.render":                  "文書を検証し、本文と署名欄を HTML で出力",
	"example.render":                `  mdsig render contract.md -o contract.html`,
	"flag.render --out":             "出力する HTML ファイル（既定：stdout）",
	"flag.render --offline":         "ネットワークを使用しない",
	"flag.render --fetch-resources": "https:// のリソースを取得してハッシュを検証",
	"flag.render --no-revocation":   "撤回リストを取得しない",
	"flag.render --keyserver":       "pgp のみ：鍵を検索する https:// のキーサーバ",
	"flag.render --key-directory":   "directory のみ：今回の実行に限り追加で信頼する https:// の鍵ディレクトリ（繰り返し指定可）",
	"flag.render --tsa-root":        "タイムスタンプトークンの検証で追加で信頼するルート証明書（繰り返し指定可）",

	// --- require, member-record
	"short.require":         "require の値の操作",
	"short.require explain": "require の値を検査し、文章で説明（- で stdin から読み取る）",
	"example.require explain": `  mdsig require explain "git-hosting:github.com/alice role=approver"
  printf 'step\n  dns:example.com\nstep any=2\n  directory:*@example.com\n' | mdsig require explain -`,
	"flag.require explain --json": "解析した値を JSON で出力",
	"short.member-record":         "DNS の名簿に署名者を登録する TXT レコードを表示",
	"example.member-record": `  mdsig member-record directory:alice@example.com example.com
  mdsig member-record directory:alice@example.com example.com --check`,
	"flag.member-record --check": "システムのリゾルバでレコードを検索し、登録の有無を報告",

	// --- help, completion
	"short.help": "コマンドのヘルプを表示",
	"long.help":  "任意のコマンドのヘルプを表示します。\n\"mdsig help [コマンド名]\" と入力すると、そのコマンドの詳細を表示します。",

	"short.completion": "シェルの補完スクリプトを生成",
	"long.completion": `指定したシェル用の mdsig の補完スクリプトを生成します。
設定方法は、各シェルのヘルプ（例：mdsig completion zsh --help）を参照してください。`,
	"short.completion bash": "bash の補完スクリプトを生成",
	"long.completion bash": `bash の補完スクリプトを生成します。
bash-completion パッケージが必要です。

現在のシェルで有効にする：

	source <(mdsig completion bash)

新しいセッションで常に有効にする：

  Linux：
	mdsig completion bash > /etc/bash_completion.d/mdsig

  macOS：
	mdsig completion bash > $(brew --prefix)/etc/bash_completion.d/mdsig

設定後に新しいシェルを開始すると有効になります。`,
	"flag.completion bash --no-descriptions": noDescriptionsJA,
	"short.completion zsh":                   "zsh の補完スクリプトを生成",
	"long.completion zsh": `zsh の補完スクリプトを生成します。

補完が有効でない場合は、次の行を ~/.zshrc に一度追加してください：

	autoload -U compinit; compinit

現在のシェルで有効にする：

	source <(mdsig completion zsh)

新しいセッションで常に有効にする：

  Linux：
	mdsig completion zsh > "${fpath[1]}/_mdsig"

  macOS：
	mdsig completion zsh > $(brew --prefix)/share/zsh/site-functions/_mdsig

設定後に新しいシェルを開始すると有効になります。`,
	"flag.completion zsh --no-descriptions": noDescriptionsJA,
	"short.completion fish":                 "fish の補完スクリプトを生成",
	"long.completion fish": `fish の補完スクリプトを生成します。

現在のシェルで有効にする：

	mdsig completion fish | source

新しいセッションで常に有効にする：

	mdsig completion fish > ~/.config/fish/completions/mdsig.fish

設定後に新しいシェルを開始すると有効になります。`,
	"flag.completion fish --no-descriptions": noDescriptionsJA,
	"short.completion powershell":            "PowerShell の補完スクリプトを生成",
	"long.completion powershell": `PowerShell の補完スクリプトを生成します。

現在のシェルで有効にする：

	mdsig completion powershell | Out-String | Invoke-Expression

新しいセッションで常に有効にするには、上の出力を PowerShell のプロファイルに追加してください。`,
	"flag.completion powershell --no-descriptions": noDescriptionsJA,
}
