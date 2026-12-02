# app-releases

GraphBCI・PaperStudioAI・Tsuzuri・KomonjoTranslator の配布物を公開するリポジトリである．ソースは各アプリの非公開リポジトリにあり，ここには置かない．

- **Releases**: タグ `<app>-v<版>`（例: `paperstudioai-v1.2.0`）ごとに，mac の DMG と Windows の setup.exe を置く
- **releases.json**: 各アプリの最新版の項．配布先のアプリは 1 日 1 回これを読み，新しい版を知らせ，アプリ内で更新する

どちらも各アプリの `release.yml` が書く．手で書き換えない．項の形と署名の規則は app-update-kit の `src/update_kit/manifest.py` にある．各項は Ed25519 で署名され，署名が合わない項は配布先のアプリが使わない．

## 入れ方（初回）

- **macOS**: DMG を開き，アプリを「アプリケーション」へドラッグする．署名していないので，初回は「システム設定」→「プライバシーとセキュリティ」の「このまま開く」を押す．2 回目以降はアプリ内で更新できる
- **Windows**: `setup.exe` を実行する．SmartScreen が止めたら「詳細情報」→「実行」を押す
