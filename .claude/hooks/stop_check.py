#!/usr/bin/env python3
"""Stop hook の本体: エージェントが終わろうとしたとき，検査と並列レビューが済んでいるかを確かめる。

hook として（stdin に JSON を受け取る）:
  SessionStart  作業ツリーの中身を基準点として記録する
  Stop          基準点から変わっていれば検査し，失敗かレビュー未実施なら差し戻す

コマンドとして（終える前に自分で検査するときと，parallel-review skill が使う）:
  python3 stop_check.py check           Stop と同じ検査を走らせる。合格すれば，中身が変わるまで Stop は走らせ直さない
  python3 stop_check.py diff [--stat]   このセッションで変わった分の差分を出す
  python3 stop_check.py review-done     いまの内容をレビュー済みとして記録する
  python3 stop_check.py status          記録の状態を出す

決めごと:
- 変更の有無はコミットではなく中身（git の tree）で判定する。レビュー後にコミットしても記録は有効で，
  セッション開始前からあった未コミットの変更は対象に入らない
- 検査は scripts/check-fast.sh（全体の検査が制限時間に収まらないとき用），scripts/check.sh の順に探す。
  どちらも無ければ，変更したファイルの構文と衝突印だけを見る
- 差し戻しは続けて 3 回まで。中身が変わらなければその場で打ち切る。
  時間切れと打ち切りは合格にせず，未確認・未合格と表示する
- hook 自身の不具合では作業を止めない（表示して通す）
- 記録と git のオブジェクトは一時領域へ置き，リポジトリの中には何も書かない
- 秘匿ファイルと大きいファイルは，中身を一時領域へ写さず ID だけを取る。差分にも出さない

環境変数: STOP_CHECK=off で無効，STOP_CHECK_TIMEOUT で制限時間（秒．既定は hook 120，check 540）を変える。
STOP_CHECK_REVIEW=always で，無人実行（claude -p，codex exec，agy -p）にもレビューを求める。
ticket-auto の無人実行（TICKET_RUNNER_WORKTREE）は自前のゲートを持つので対象外にする。

.agents/ の無いリポジトリへも 1 ファイルで置けるよう，hook_io.py などには依存しない。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import warnings
from pathlib import Path

DEFAULT_TIMEOUT = 120
COMMAND_TIMEOUT = 540  # 自分で走らせる check は，hook の時間切れより長く待てる
MAX_BLOCKS = 3
GIT_TIMEOUT = 30
CHECK_SCRIPTS = ("scripts/check-fast.sh", "scripts/check.sh")
MAX_SCAN_BYTES = 2_000_000
HEAVY_TOTAL_BYTES = 200_000_000
SECRET_NAME = re.compile(
    r"^\.env($|\.(?!example$|sample$|template$))|\.(pem|key|p12|pfx)$|^id_(rsa|ed25519|ecdsa)$"
    r"|(credential|secret|service.?account).*\.json$",
    re.I,
)
STATE_KEEP_DAYS = 7
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".ruff_cache", "Library", "Temp"}
OUTPUT_TAIL = 6000


class CheckError(Exception):
    """hook の内部で起きた，検査結果ではない失敗。"""


# --- 状態の置き場所 ----------------------------------------------------------


def state_root() -> Path:
    """hook とシェルで TMPDIR が違っても同じ場所を指すよう，POSIX では /tmp に固定する。"""
    override = os.environ.get("STOP_CHECK_STATE")
    if override:
        root = Path(override)
    elif os.name == "nt":
        root = Path(tempfile.gettempdir()) / "stop-check"
    else:
        root = Path("/tmp") / f"stop-check-{os.getuid()}"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name != "nt" and (root.is_symlink() or root.stat().st_uid != os.getuid()):
        raise CheckError(f"{root} の所有者が違う")
    return root


def safe_name(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", text) or "no-session"


def git_output(cwd: Path, *args: str) -> str:
    """git の出力。Git 管理外や失敗は空文字。"""
    try:
        proc = subprocess.run(
            ["git", "-C", str(cwd), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=GIT_TIMEOUT,
            env=git_env(),
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return proc.stdout.strip() if proc.returncode == 0 else ""


def git_env(extra: dict | None = None) -> dict:
    """呼び出し元の git の指定（GIT_DIR など）を引き継がない環境。"""
    drop = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_COMMON_DIR", "GIT_PREFIX")
    return {**{k: v for k, v in os.environ.items() if k not in drop}, **(extra or {})}


def common_dir(cwd: Path) -> str:
    return git_output(cwd, "rev-parse", "--path-format=absolute", "--git-common-dir")


def root_of(start: Path) -> Path:
    """記録の単位になる場所。hook とコマンドで一致するよう，git のルートか，この仕組みを置いた場所にそろえる。"""
    top = git_output(start, "rev-parse", "--show-toplevel")
    if top:
        return Path(top).resolve()
    start = start.resolve()
    for folder in (start, *start.parents):
        if any((folder / place / "stop_check.py").is_file() for place in (".agents/scripts", ".claude/hooks")):
            return folder
    return start


def project_dir() -> Path:
    raw = os.environ.get("CLAUDE_PROJECT_DIR")
    return (Path(raw) if raw and Path(raw).is_dir() else Path.cwd()).resolve()


def project_root() -> Path:
    return root_of(project_dir())


def locate(payload: dict) -> tuple[Path, Path]:
    """(記録の単位, scripts/check.sh を探す場所)。途中で同じリポジトリの worktree へ移っていればそちらを見る。"""
    project = project_dir()
    root = root_of(project)
    cwd = payload.get("cwd")
    if isinstance(cwd, str) and Path(cwd).is_dir():
        other = root_of(Path(cwd))
        if other != root and common_dir(root) and common_dir(other) == common_dir(root):
            moved = other / project.relative_to(root)
            return other, moved if moved.is_dir() else other
    return root, project


class Store:
    """プロジェクトとセッションの記録。"""

    def __init__(self, root: Path, session: str) -> None:
        """置き場所を決め，無ければ作る。"""
        self.root = root
        key = hashlib.sha256(str(root).encode()).hexdigest()[:16]
        self.project = state_root() / key
        self.session = self.project / "sessions" / safe_name(session)
        self.objects = self.session / "objects"
        self.objects.mkdir(parents=True, exist_ok=True)
        self.file = self.session / "state.json"

    def load(self) -> dict:
        """セッションの記録を読む。無いか壊れていれば空。"""
        try:
            data = json.loads(self.file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def save(self, data: dict) -> None:
        """セッションの記録を書く。並行する hook が書きかけを読まないよう置き換える。"""
        tmp = self.file.with_suffix(f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.file)

    def marked(self, kind: str, tree: str) -> bool:
        """この中身に印（passed / reviewed）があるか。"""
        return (self.project / kind / tree).exists()

    def mark(self, kind: str, tree: str) -> None:
        """この中身に印を付ける。印はセッションをまたいで効く。"""
        path = self.project / kind / tree
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()

    def prune(self) -> None:
        """古いセッションの記録を消す。"""
        limit = time.time() - STATE_KEEP_DAYS * 86400
        for old in (self.project / "sessions").iterdir():
            if old != self.session and old.stat().st_mtime < limit:
                shutil.rmtree(old, ignore_errors=True)


# --- 作業ツリーの中身 ---------------------------------------------------------


class Snapshot:
    """作業ツリーの中身を表す ID と，2 つの ID の差を扱う。"""

    def __init__(self, store: Store) -> None:
        """Git 管理下かを調べ，オブジェクトの書き込み先を一時領域へ向ける。"""
        self.root, self.store = store.root, store
        probe = self._git("rev-parse", "--absolute-git-dir", check=False)
        self.git_dir = Path(probe.stdout.strip()) if probe.returncode == 0 else None
        self.common = Path(common_dir(self.root)) if self.git_dir else None
        if self.common:
            self.env = {
                "GIT_OBJECT_DIRECTORY": str(store.objects),
                "GIT_ALTERNATE_OBJECT_DIRECTORIES": str(self.common / "objects"),
            }

    def _git(
        self, *args: str, check: bool = True, env: dict | None = None, stdin: str = ""
    ) -> subprocess.CompletedProcess:
        # splitIndex のままだと，写した index の更新でも .git へ書く
        config = ("-c", "core.quotePath=false", "-c", "core.splitIndex=false", "-c", "core.fsmonitor=false")
        try:
            proc = subprocess.run(
                ["git", "-C", str(self.root), *config, *args],
                input=stdin,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=GIT_TIMEOUT,
                env=git_env(env),
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise CheckError(f"git {args[0]}: {error}") from error
        if check and proc.returncode != 0:
            raise CheckError(f"git {args[0]}: {proc.stderr.strip()[:300]}")
        return proc

    def current(self) -> str:
        """いまの中身の ID。"""
        return self._git_tree(self.git_dir) if self.git_dir else self._listing()

    def _git_tree(self, git_dir: Path) -> str:
        """index の写しへ全変更を載せて tree にする。本物の index とオブジェクトには触れない。"""
        index = self.store.session / f"index.{os.getpid()}"
        source = git_dir / "index"
        try:
            if source.exists():
                shutil.copy2(source, index)
            env = {**self.env, "GIT_INDEX_FILE": str(index)}
            plain, direct = self._sort_out(env)
            self._git("update-index", "-z", "--add", "--remove", "--replace", "--stdin", env=env, stdin=plain)
            self._git("update-index", "-z", "--add", "--replace", "--index-info", env=env, stdin=direct)
            return self._git("write-tree", "--missing-ok", env=env).stdout.strip()
        finally:
            index.unlink(missing_ok=True)
            index.with_name(index.name + ".lock").unlink(missing_ok=True)

    def _sort_out(self, env: dict) -> tuple[str, str]:
        """変更のあるパスを，git にそのまま載せさせるものと，こちらで ID を決めるものに分ける。"""
        listed = self._git("ls-files", "-z", "-m", "-o", "--exclude-standard", env=env).stdout.split("\0")
        for entry in self._git("ls-files", "-z", "-s", env=env).stdout.split("\0"):
            meta, _, path = entry.partition("\t")
            # 入れ子のリポジトリ（中の変更は -m に出ない）と，衝突中のパス
            if meta.startswith("160000") or (meta and not meta.endswith(" 0")):
                listed.append(path)
        paths = sorted({path.rstrip("/") for path in listed if path})

        plain: list[str] = []
        direct: list[str] = []
        files: list[tuple[str, os.stat_result]] = []
        for path in paths:
            full = self.root / path
            if full.is_dir() and not full.is_symlink():
                if (full / ".git").exists():
                    direct.append(self._nested(path))
            elif full.is_symlink() or not full.exists():
                plain.append(path)
            else:
                files.append((path, full.stat()))

        lfs = self._lfs_paths([path for path, _ in files], env)
        heavy = sum(stat.st_size for _, stat in files) > HEAVY_TOTAL_BYTES
        for path, stat in files:
            mode = "100755" if stat.st_mode & 0o100 else "100644"
            large = stat.st_size > MAX_SCAN_BYTES
            if not os.access(self.root / path, os.R_OK) or (large and heavy):
                oid = self._blob(f"stop-check: 中身は見ていない（{stat.st_size} bytes, mtime {stat.st_mtime_ns}）\n")
            elif path in lfs:
                oid = self._blob(lfs_pointer(self.root / path))
            elif large or SECRET_NAME.search(Path(path).name):
                oid = self._git("hash-object", "--", path, env=env).stdout.strip()  # -w が無いので中身は残らない
            else:
                plain.append(path)
                continue
            direct.append(f"{mode} {oid}\t{path}")
        return "".join(f"{path}\0" for path in plain), "".join(f"{entry}\0" for entry in direct)

    def _blob(self, text: str) -> str:
        return self._git("hash-object", "-w", "--stdin", "--no-filters", env=self.env, stdin=text).stdout.strip()

    def _nested(self, path: str) -> str:
        """入れ子のリポジトリ。変更が無ければ commit，あれば変更の一覧で表す。"""
        folder = self.root / path
        head = git_output(folder, "rev-parse", "--verify", "-q", "HEAD")
        status = git_output(folder, "status", "--porcelain", "-uall")
        if head and not status:
            return f"160000 {head}\t{path}"
        lines = [f"stop-check: 入れ子のリポジトリ {head or '（コミット無し）'}"]
        for line in status.splitlines():
            try:
                stat = (folder / line[3:].strip('"')).lstat()
                line += f" ({stat.st_size} bytes, mtime {stat.st_mtime_ns})"
            except OSError:
                pass
            lines.append(line)
        return f"100644 {self._blob(chr(10).join(lines) + chr(10))}\t{path}"

    def _lfs_paths(self, paths: list[str], env: dict) -> set[str]:
        if not paths:
            return set()
        names = "".join(f"{path}\0" for path in paths)
        fields = self._git("check-attr", "-z", "--stdin", "filter", env=env, stdin=names).stdout.split("\0")
        return {path for path, value in zip(fields[::3], fields[2::3]) if value == "lfs"}

    def empty(self) -> str:
        """空の tree。"""
        return self._git("mktree", env=self.env).stdout.strip()

    def inherited_base(self) -> str | None:
        """途中で作られた worktree の基準点。元の作業ツリーの HEAD から分かれた所とする。"""
        if not self.git_dir or not self.common or self.git_dir.resolve() == self.common.resolve():
            return None
        main = git_output(self.common, "rev-parse", "--verify", "-q", "HEAD")
        fork = git_output(self.root, "merge-base", main, "HEAD") if main else ""
        return git_output(self.root, "rev-parse", f"{fork}^{{tree}}") or None if fork else None

    def _listing(self) -> str:
        """Git 管理外では，パス・大きさ・更新時刻の一覧で代える。"""
        entries: dict[str, list[int]] = {}
        for base, dirs, files in os.walk(self.root):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for name in files:
                path = Path(base) / name
                try:
                    stat = path.stat()
                except OSError:
                    continue
                entries[path.relative_to(self.root).as_posix()] = [stat.st_size, stat.st_mtime_ns]
        text = json.dumps(entries, sort_keys=True)
        tree = hashlib.sha256(text.encode()).hexdigest()
        (self.store.session / f"{tree}.json").write_text(text, encoding="utf-8")
        return tree

    def changed(self, base: str, now: str, deleted: bool = False) -> list[str]:
        """base から now で追加・変更されたファイル。削除は deleted のときだけ含める。"""
        if self.git_dir:
            only = () if deleted else ("--diff-filter=d",)
            args = ("diff-tree", "-r", "-z", "--no-renames", "--name-only", *only, base, now)
            return [p for p in self._git(*args, env=self.env).stdout.split("\0") if p]
        old, new = self._listed(base), self._listed(now)
        paths = {*new, *(old if deleted else ())}
        return sorted(path for path in paths if old.get(path) != new.get(path))

    def _listed(self, tree: str) -> dict:
        return json.loads((self.store.session / f"{tree}.json").read_text(encoding="utf-8"))

    def has(self, tree: str, path: str) -> bool:
        """tree にこのファイルがあるか。"""
        if not self.git_dir:
            return path in self._listed(tree)
        return bool(self._git("ls-tree", "-z", tree, "--", f":(literal){path}", env=self.env).stdout)

    def before(self, base: str, path: str) -> str | None:
        """base でのファイルの中身。無ければ None。"""
        if not self.git_dir:
            return None
        proc = self._git("show", f"{base}:{path}", check=False, env=self.env)
        return proc.stdout if proc.returncode == 0 else None

    def diff(self, base: str, now: str, stat: bool) -> str:
        """人とレビュー役が読む差分。中身を写していないファイルは，名前だけを添える。"""
        if not self.git_dir:
            return "\n".join(self.changed(base, now))
        raw = self._git("diff-tree", "-r", "-z", "--no-renames", base, now, env=self.env).stdout.split("\0")
        entries = [(meta.split()[2:4], path) for meta, path in zip(raw[::2], raw[1::2])]
        oids = sorted({oid for pair, _ in entries for oid in pair if oid.strip("0")})
        found = self._git("cat-file", "--batch-check", env=self.env, stdin="\n".join([*oids, ""])).stdout
        missing = {line.split()[0] for line in found.splitlines() if line.endswith(" missing")}
        # サブモジュールの commit も missing になるが，diff は番号だけを出すので除かなくてよい
        modules = {path for meta, path in zip(raw[::2], raw[1::2]) if "160000" in meta}
        hidden = [path for pair, path in entries if missing.intersection(pair) and path not in modules]
        options = ["--stat"] if stat else []
        excluded = [f":(top,exclude,literal){path}" for path in hidden]
        text = self._git("diff", "--no-ext-diff", *options, base, now, "--", ".", *excluded, env=self.env).stdout
        return text + "".join(f"# 変更あり（秘匿か大容量なので中身は出さない）: {path}\n" for path in hidden)


def lfs_pointer(path: Path) -> str:
    """Git LFS がコミットする中身（ポインタ）。編集後とコミット後で ID が変わらないよう，同じものを作る。"""
    digest, size = hashlib.sha256(), 0
    with path.open("rb") as stream:
        head = stream.read(1024)
        if not head or head.startswith(b"version https://git-lfs"):
            return head.decode("utf-8", errors="replace")
        while head:
            digest.update(head)
            size += len(head)
            head = stream.read(1 << 20)
    return f"version https://git-lfs.github.com/spec/v1\noid sha256:{digest.hexdigest()}\nsize {size}\n"


# --- 検査 --------------------------------------------------------------------


def syntax_error(path: str, text: str) -> str | None:
    """構文の誤り。対象外の種類と，正しいものは None。"""
    name = Path(path).name
    suffix = Path(path).suffix.lower()
    if re.search(r"^<{7} ", text, re.M) and re.search(r"^>{7} ", text, re.M):
        return "マージの衝突印が残っている"
    try:
        if suffix == ".py":
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                compile(text, path, "exec", dont_inherit=True)
        elif suffix == ".json" and not name.startswith(("tsconfig", "jsconfig")) and ".vscode/" not in path:
            json.loads(text)
        elif suffix == ".toml":
            try:
                import tomllib
            except ImportError:
                return None
            tomllib.loads(text)
        elif suffix in (".sh", ".bash") and shutil.which("bash") and "zsh" not in text.split("\n", 1)[0]:
            proc = subprocess.run(
                ["bash", "-n"], input=text, capture_output=True, text=True, encoding="utf-8", timeout=20, check=False
            )
            if proc.returncode != 0:
                return proc.stderr.strip()[:300]
    except (SyntaxError, ValueError) as error:
        return str(error)[:300]
    except (OSError, subprocess.SubprocessError):
        return None
    return None


def generic_check(snapshot: Snapshot, base: str, now: str) -> str:
    """変更したファイルの構文を見る。元から壊れていたものは，この作業の失敗に数えない。"""
    problems = []
    for path in snapshot.changed(base, now):
        full = snapshot.root / path
        try:
            if full.is_symlink() or not full.is_file() or full.stat().st_size > MAX_SCAN_BYTES:
                continue
            text = full.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError):
            continue
        error = syntax_error(path, text)
        if not error:
            continue
        old = snapshot.before(base, path)
        if old is None or syntax_error(path, old.lstrip("\ufeff")) is None:
            problems.append(f"{path}: {error}")
    return "\n".join(problems)


def kill_group(pid: int) -> None:
    """検査が起動したプロセスを，残った子ごと止める。"""
    if os.name != "nt":
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


def run_script(folder: Path, script: str, timeout: float) -> tuple[str, str]:
    """検査のスクリプトを実行し，(ok | failed | timeout, 出力) を返す。"""
    # 出力はファイルで受ける。パイプだと，残った孫プロセスが閉じるまで待ち続ける
    with tempfile.TemporaryFile() as log:
        proc = subprocess.Popen(
            ["bash", script],
            cwd=folder,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=log,
            start_new_session=os.name != "nt",
        )

        def interrupted(number: int, _frame: object) -> None:
            # 利用者の中断やハーネスの時間切れ。別セッションで動く検査を置き去りにしない
            kill_group(proc.pid)
            raise SystemExit(128 + number)

        signals = [getattr(signal, name) for name in ("SIGTERM", "SIGINT", "SIGHUP") if hasattr(signal, name)]
        previous = {number: signal.signal(number, interrupted) for number in signals}
        try:
            code = proc.wait(timeout=timeout)
            result = "ok" if code == 0 else "failed"
        except subprocess.TimeoutExpired:
            result = "timeout"
            proc.kill()
        finally:
            kill_group(proc.pid)
            for number, handler in previous.items():
                signal.signal(number, handler)
        proc.wait()
        log.seek(0)
        return result, log.read().decode("utf-8", errors="replace")[-OUTPUT_TAIL:]


# --- hook の応答 --------------------------------------------------------------


def detect_harness(payload: dict) -> str:
    if any(key in payload for key in ("conversationId", "workspacePaths")):
        return "antigravity"
    return "claude" if os.environ.get("CLAUDE_PROJECT_DIR") else "codex"


def send_back(harness: str, reason: str) -> int:
    """終わらせずに続けさせる。Antigravity だけは終了コードではなく JSON で伝える。"""
    if harness == "antigravity":
        print(json.dumps({"decision": "continue", "reason": reason}, ensure_ascii=False))
        return 0
    # stdout が空で stderr に "no such file" があると，Claude Code は hook 自体が無いとみなす
    print("stop-check: 差し戻し")
    print(reason, file=sys.stderr)
    return 2


def let_stop(harness: str, notice: str = "") -> int:
    if harness == "antigravity":
        if notice:
            print(notice, file=sys.stderr)
        print("{}")
    elif notice:
        print(json.dumps({"systemMessage": f"[stop-check] {notice}"}, ensure_ascii=False))
    return 0


REVIEW_REQUEST = """この変更はまだ並列レビューを受けていない．parallel-review skill に従い，次を 1 巡だけ行うこと．
1. 差分を取る: python3 {script} diff
2. レビュー役 3 つを 1 つのメッセージで同時に起動する．差分と元の依頼だけを渡し，自分の結論は渡さない
   コード: 正しさ / 安全性と壊れやすさ / 要件とテスト．原稿: 主張と論理 / 出典と数値 / 要件と読みやすさ
3. 別の 1 役に指摘を照合させ，ファイルと行の根拠があるものだけを直す．
   直した後は検査で確かめ，再レビューはしない
4. 記録する: python3 {script} review-done
ユーザーの返答を待つ途中のとき，または自分が変えていない変更（別のセッションの作業など）しか
無いときは，レビューせずにその旨を書いて終えてよい．"""


def waiting_for_agents(payload: dict) -> bool:
    """背景のサブエージェントの結果を待っているだけなら，まだ終わりではない。"""
    for task in payload.get("background_tasks") or []:
        if isinstance(task, dict) and task.get("type") in ("subagent", "workflow"):
            if task.get("status", "running") in ("running", "pending"):
                return True
    return False


def noninteractive(command: str) -> bool:
    """コマンド行が codex exec か agy -p なら真。"""
    words = command.split()
    names = [Path(word).name for word in words[:2]]
    if "codex" in names:
        rest = words[names.index("codex") + 1 :]
        for i, word in enumerate(rest):
            if word in ("exec", "e"):
                return True
            if not word.startswith("-") and (i == 0 or not rest[i - 1].startswith("-")):
                return False
    if "agy" in names:
        return any(re.match(r"--?(p|print|prompt)(=|$)", word) for word in words)
    return False


def unattended() -> bool:
    """人が見ていない実行か。Codex と Antigravity は payload に印が無いので，親プロセスのコマンド行で見分ける。"""
    if os.environ.get("CLAUDE_CODE_ENTRYPOINT", "").startswith("sdk"):
        return True
    if os.name == "nt" or os.environ.get("CLAUDE_PROJECT_DIR"):
        return False
    try:
        listing = subprocess.run(
            ["ps", "-axo", "pid=,ppid=,args="],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    table = {}
    for line in listing.splitlines():
        fields = line.split(None, 2)
        if len(fields) == 3:
            table[fields[0]] = (fields[1], fields[2])
    pid = str(os.getppid())
    while pid in table:
        parent, command = table.pop(pid)
        if noninteractive(command):
            return True
        pid = parent
    return False


def made_by_check(snapshot: Snapshot, state: dict, before: str, now: str) -> bool:
    """検査の前後の差が，検査の生成物だけか。既存のファイルが変わっていれば，誰かが検査中に編集したとみなす。"""
    known = set(state.get("generated", []))
    altered = snapshot.changed(before, now, deleted=True)
    if any(path not in known and snapshot.has(before, path) for path in altered):
        return False
    state["generated"] = sorted(known | set(altered))[:1000]
    return True


def passed_key(root: Path, folder: Path, tree: str) -> str:
    """合格の印の名前。下位フォルダの検査の合格を，プロジェクト全体の合格と取り違えないよう分ける。"""
    if folder == root:
        return tree
    return f"{tree}-{hashlib.sha256(str(folder).encode()).hexdigest()[:8]}"


def run_check(
    snapshot: Snapshot, state: dict, folder: Path, base: str, now: str, timeout: float
) -> tuple[str, str, str, str, bool]:
    """検査を 1 回走らせ，合格なら中身に印を付ける。(結果, 検査の名前, 出力, 検査後の中身, 編集されたか) を返す。

    結果は ok | failed | timeout | disturbed。disturbed は，合格したが実行中に誰かが編集したことを表す。
    """
    store = snapshot.store
    edited = False
    label = next((name for name in CHECK_SCRIPTS if (folder / name).is_file()), "")
    if not label:
        label = "変更したファイルの構文検査"
        output = generic_check(snapshot, base, now)
        result = "failed" if output else "ok"
    else:
        result, output = run_script(folder, label, timeout)
        before, now = now, snapshot.current()
        if before != now:
            if made_by_check(snapshot, state, before, now):
                if store.marked("reviewed", before):
                    store.mark("reviewed", now)  # 検査自身の生成物で，レビューの記録を外さない
            else:
                edited = True  # 失敗や時間切れでも，検査していない中身を「済み」にしない
                result = "disturbed" if result == "ok" else result
    if result == "ok":
        store.mark("passed", passed_key(snapshot.root, folder, now))
    return result, label, output, now, edited


def on_stop(payload: dict, harness: str, store: Store, folder: Path) -> int:
    if harness == "antigravity" and payload.get("terminationReason") in ("USER_CANCELED", "ERROR"):
        return let_stop(harness)
    if payload.get("fullyIdle") is False or waiting_for_agents(payload):
        return let_stop(harness)

    snapshot = Snapshot(store)
    state = store.load()
    now = snapshot.current()
    if state.get("base") is None:
        # 導入前から続くセッションなど。どこからが自分の変更か分からないので，ここを基準点にする
        lost = state.get("lost")
        state = {"base": snapshot.inherited_base() or now}
        store.save(state)
        if state["base"] == now:
            return let_stop(harness, f"未確認: 開始時の内容を記録できなかった（{lost}）" if lost else "")
    base = state["base"]
    if now in (base, state.get("settled")):
        return let_stop(harness)

    continuing = bool(payload.get("stop_hook_active") or payload.get("continuationActive"))
    if not continuing:
        state.update(blocks=0, asked=False)

    notices = []
    disturbed = False
    if not store.marked("passed", passed_key(snapshot.root, folder, now)):
        timeout = float(os.environ.get("STOP_CHECK_TIMEOUT") or DEFAULT_TIMEOUT)
        result, label, output, now, disturbed = run_check(snapshot, state, folder, base, now, timeout)
        if result == "disturbed":
            notices.append(f"未確認: {label} の実行中にファイルが変わった")
        elif result == "timeout":
            notices.append(f"未確認: {label} が {timeout:.0f} 秒で終わらなかった")
        elif result == "failed":
            state["blocks"] = state.get("blocks", 0) + 1
            # 差し戻しても中身が変わらないなら，エージェントには直せない失敗である
            stuck = continuing and state.get("failed") == now
            if state["blocks"] <= MAX_BLOCKS and not stuck:
                state["failed"] = now
                store.save(state)
                return send_back(
                    harness,
                    f"{label} が失敗した（{state['blocks']}/{MAX_BLOCKS} 回目）．原因を直すこと．\n{output}\n"
                    "検査が誤っている，または必要なものに届かないときは，検査を緩めず，何が妨げかを報告すること．",
                )
            notices.append(f"未合格のまま終了: {label} が差し戻し後も失敗している")

    if store.marked("reviewed", now):
        state["reviewed"] = now
    elif os.environ.get("STOP_CHECK_REVIEW") == "always" or not unattended():
        # 無人実行には，費用が読めないのでレビューを求めない
        if not state.get("asked") and state.get("blocks", 0) < MAX_BLOCKS:
            state.update(asked=True, blocks=state.get("blocks", 0) + 1)
            store.save(state)
            script = Path(__file__).resolve()
            script = script.relative_to(folder) if folder in script.parents else script
            return send_back(harness, "\n".join([*notices, REVIEW_REQUEST.format(script=script.as_posix())]))
        notices.append("並列レビューが未実施，または記録後にファイルが変わっている")

    state.update(settled=None if disturbed else now, blocks=0, asked=False)
    store.save(state)
    return let_stop(harness, "．".join(notices))


def on_start(store: Store) -> None:
    """基準点を記録する。再開や圧縮では，元の基準点を保つ。"""
    if "base" not in store.load():
        try:
            store.save({"base": Snapshot(store).current()})
        except CheckError as error:
            store.save({"lost": str(error)[:200]})
    store.prune()


def disabled() -> bool:
    return os.environ.get("STOP_CHECK") == "off" or bool(os.environ.get("TICKET_RUNNER_WORKTREE"))


def hook_main(payload: dict) -> int:
    harness = detect_harness(payload)
    event = os.environ.get("HOOK_EVENT") or str(payload.get("hook_event_name") or "Stop")
    if disabled():
        return let_stop(harness) if event == "Stop" else 0
    try:
        session = str(payload.get("session_id") or payload.get("conversationId") or "")
        if event == "SessionStart":
            on_start(Store(project_root(), session))
            return 0
        root, folder = locate(payload)
        return on_stop(payload, harness, Store(root, session), folder)
    except Exception as error:  # noqa: BLE001 - hook の不具合で作業を止めない
        return 0 if event == "SessionStart" else let_stop(harness, f"未確認: hook を実行できなかった（{error}）")


# --- コマンド ------------------------------------------------------------------


def check_folder(root: Path) -> Path:
    """検査のスクリプトを探す場所。今いる場所から記録の単位まで上る。"""
    start = Path.cwd().resolve()
    for folder in (start, *start.parents):
        if any((folder / name).is_file() for name in CHECK_SCRIPTS):
            return folder
        if folder == root:
            break
    return root


def command_check(snapshot: Snapshot, state: dict, now: str) -> int:
    """終了前と同じ検査を自分で走らせる。合格すれば，中身が変わるまで Stop hook は走らせ直さない。"""
    store = snapshot.store
    folder = check_folder(snapshot.root)
    if store.marked("passed", passed_key(snapshot.root, folder, now)):
        print(f"検査済み: 前回の合格から変わっていない（{now[:12]}）")
        return 0
    base = state.get("base") or snapshot.inherited_base()
    if base is None and snapshot.git_dir:
        base = git_output(snapshot.root, "rev-parse", "--verify", "-q", "HEAD^{tree}") or snapshot.empty()
    if base is None and not any((folder / name).is_file() for name in CHECK_SCRIPTS):
        print("未確認: 基準点も検査のスクリプトも無い．変更したファイルを直接確かめること", file=sys.stderr)
        return 1
    timeout = float(os.environ.get("STOP_CHECK_TIMEOUT") or COMMAND_TIMEOUT)
    generated = state.get("generated")
    result, label, output, now, _ = run_check(snapshot, state, folder, base or now, now, timeout)
    if state.get("generated") != generated and state.get("base") is not None:
        store.save(state)
    if output:
        print(output.rstrip())
    words = {
        "ok": "合格",
        "failed": "失敗",
        "timeout": f"未確認: {timeout:.0f} 秒で終わらなかった",
        "disturbed": "未確認: 実行中にファイルが変わった",
    }
    print(f"{label}: {words[result]}")
    return 0 if result == "ok" else 1


def command_main(argv: list[str]) -> int:
    names = ("CLAUDE_CODE_SESSION_ID", "CODEX_THREAD_ID", "ANTIGRAVITY_CONVERSATION_ID")
    session = next((os.environ[name] for name in names if os.environ.get(name)), "")
    store = Store(root_of(Path.cwd()), session)
    snapshot = Snapshot(store)
    state, now = store.load(), snapshot.current()
    if argv[0] == "review-done":
        store.mark("reviewed", now)
        print(f"レビュー済みとして記録した: {now[:12]}")
        return 0
    if argv[0] == "check":
        return command_check(snapshot, state, now)
    base = state.get("reviewed") or state.get("base") or snapshot.inherited_base()
    if argv[0] == "diff":
        if base is None and snapshot.git_dir:
            print("# セッションの基準点が無いので HEAD からの差分を出す", file=sys.stderr)
            base = "HEAD" if git_output(snapshot.root, "rev-parse", "--verify", "-q", "HEAD") else snapshot.empty()
        print(snapshot.diff(base, now, "--stat" in argv) if base else "基準点が無い．変更したファイルを直接渡すこと")
        return 0
    if argv[0] == "status":
        flags = {kind: store.marked(kind, now) for kind in ("passed", "reviewed")}
        print(json.dumps({"now": now, "base": state.get("base"), **flags}, ensure_ascii=False))
        return 0
    print("使い方: stop_check.py [check | diff [--stat] | review-done | status]", file=sys.stderr)
    return 1


def main(argv: list[str]) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    if argv[1:]:
        return command_main(argv[1:])
    try:
        payload = json.load(sys.stdin)
    except ValueError:
        payload = {}
    return hook_main(payload if isinstance(payload, dict) else {})


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
