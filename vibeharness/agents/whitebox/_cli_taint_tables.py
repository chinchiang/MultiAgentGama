"""命令列直譯器、包裝器與執行器的污染分析選項表（供 `ai_static_scanner` 的 VH-AI-006 使用）。
Command-line option tables for interpreters, wrappers and runners (used by `ai_static_scanner`'s VH-AI-006).
"""

import re
from typing import Dict


class _Options:
    """一個程式（或子命令）的命令列選項規格：哪些選項帶值、哪些選項的值是程式碼／腳本／模組，以及選項之後的位置引數意義。
    The command-line option spec of a program (or subcommand): which options take a value, which options' values are
    code / a script / a module, and what the positionals after the options mean.

    - `value`：帶一個值的選項（`-u bob`、`--user=bob`、`-ubob`）／ options taking one value
    - `code`：值是要執行的程式碼或命令字串（`-c`、`--eval`）／ options whose value is code or a command string
    - `script`、`module`：值是腳本路徑／模組名稱（`-f file`、`-m pip`）／ options whose value is a script path / module
    - `stdin`：從標準輸入讀程式（`-`、`bash -s`）／ options that read the program from standard input
    - `split`：值是以空白分隔的命令（`env -S "sh -c x"`）／ options whose value is a whitespace-split command
    - `lookup`：只查詢程式而不執行（`command -v`）／ options that only look the program up instead of running it
    - `replace`：xargs 的替換字串選項（`-I {}`）／ xargs's replace-string options
    - `entrypoint`：取代映像檔程式的選項（`docker run --entrypoint`）／ options replacing the image's program
    - `positionals`：選項之後、程式之前的位置引數個數（`timeout 5 cmd`、`docker exec ctr cmd`）／ positionals between the
      options and the program
    - `positional_high`：那些位置引數被污染時是 HIGH（`docker run <image>`）而不是 MEDIUM ／ a tainted positional there is
      HIGH (`docker run <image>`) rather than MEDIUM
    - `long_values`：未列出的 `--long` 選項預設帶值（docker）／ unlisted `--long` options take a value by default (docker)
    - `flags`：`long_values` 時不帶值的長選項 ／ long options without a value when `long_values` is set
    - `assign`：略過 `VAR=value` 指派（env）／ skip `VAR=value` assignments (env)
    - `numeric`：略過 `-5` 形式的數字選項（nice）／ skip numeric options like `-5` (nice)
    - `ci`：選項大小寫不分（PowerShell、cmd）／ options are case-insensitive (PowerShell, cmd)
    - `rest_code`：程式碼選項之後所有元素都併入命令（`cmd /c`、`pwsh -Command`）／ every element after the code option
      joins the command
    - `first`：直譯器第一個位置引數的意義："script"、"code"（awk、Windows PowerShell）、"command"（`watch`，之後全部
      併入命令）、"host"（ssh，之後全部是遠端命令）、"user"（su，繼續解析選項）／ the meaning of an interpreter's first
      positional
    - `subcommands`：位置引數為子命令時的規格（`deno eval`、`bun x`）／ specs selected by a subcommand positional
    """

    def __init__(self, value=(), code=(), script=(), module=(), stdin=(), split=(), lookup=(), replace=(),
                 entrypoint=(), positionals=0, positional_high=False, long_values=False, flags=(), assign=False,
                 numeric=False, ci=False, rest_code=False, first="script", subcommands=None, runner=False):
        self.value, self.code, self.script, self.module = set(value), set(code), set(script), set(module)
        self.stdin, self.split, self.lookup, self.replace = set(stdin), set(split), set(lookup), set(replace)
        self.entrypoint, self.flags = set(entrypoint), set(flags)
        self.positionals, self.positional_high, self.long_values = positionals, positional_high, long_values
        self.assign, self.numeric, self.ci, self.rest_code, self.first = assign, numeric, ci, rest_code, first
        self.subcommands: Dict[str, "_Options"] = subcommands or {}
        self.runner = runner


# 直譯器與 shell：會把後面的引數（或標準輸入）當成程式碼或命令執行。直譯器後面接的是腳本路徑或 `-m 模組`
# （而不是 -c／-e／--eval／-）時，只有腳本或模組本身被污染才算：其後的引數只是腳本的 argv
# Interpreters and shells: they run a later argument (or standard input) as code or a command. When an interpreter is
# followed by a script path or `-m module` (rather than -c / -e / --eval / -), only a tainted script or module
# counts: the arguments after it are just the script's argv
_SH = _Options(value={"-o", "+o", "-O", "+O"}, code={"-c"}, stdin={"-s"})
_PYTHON = _Options(value={"-W", "-X", "--check-hash-based-pycs"}, code={"-c"}, module={"-m"}, stdin={"-"})
_NODE = _Options(value={"-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--conditions",
                        "--title", "--input-type"},
                 code={"-e", "--eval", "-p", "--print"}, stdin={"-"})
_INTERPRETERS = [
    (re.compile(r"(?:ba|z|da|a|k|mk|c|tc|rba|ya|lk)?sh|fish|bash[\d.]+|ksh93"), _SH),
    (re.compile(r"python[\d.]*(?:d|m|dm|u)?(?:-dbg|-debug)?w?|py|pypy[\d.]*|ipython[\d.]*"), _PYTHON),
    (re.compile(r"node(?:js)?[\d.]*|ts-node|tsx"), _NODE),
    (re.compile(r"deno"), _Options(subcommands={
        "eval": _Options(first="code"), "run": _Options(value={"--config", "-c", "--import-map"}),
        "repl": _Options(code={"--eval"})}, first="subcommand")),
    (re.compile(r"bun"), _Options(code={"-e", "--eval", "-p", "--print"}, subcommands={
        "x": _Options(runner=True), "run": _Options(), "exec": _Options(first="command")}, first="subcommand")),
    (re.compile(r"perl[\d.]*"), _Options(value={"-I", "-M", "-m", "-x"}, code={"-e", "-E"}, stdin={"-"})),
    (re.compile(r"ruby[\d.]*|jruby|irb"), _Options(value={"-I", "-r", "-C", "-E"}, code={"-e"}, stdin={"-"})),
    (re.compile(r"php[\d.]*(?:-cli|-cgi)?"), _Options(value={"-c", "-d", "-z"}, code={"-r", "-B", "-R", "-E"},
                                                       script={"-f", "-F"})),
    (re.compile(r"lua(?:jit)?[\d.]*"), _Options(value={"-l"}, code={"-e"}, stdin={"-"})),
    (re.compile(r"tclsh[\d.]*|wish[\d.]*|jshell"), _Options()),
    (re.compile(r"expect"), _Options(code={"-c"}, script={"-f"})),
    (re.compile(r"rscript|r"), _Options(code={"-e"}, value={"--default-packages"})),
    (re.compile(r"osascript"), _Options(value={"-l", "-s"}, code={"-e"}, stdin={"-"})),
    (re.compile(r"[gmn]?awk"), _Options(value={"-v", "-F"}, script={"-f", "--file"}, first="code")),
    (re.compile(r"powershell(?:_ise)?"), _Options(
        value={"-executionpolicy", "-ep", "-ex", "-workingdirectory", "-wd", "-configurationname", "-outputformat",
               "-of", "-inputformat", "-if", "-windowstyle", "-w", "-version", "-psconsolefile", "-settingsfile"},
        code={"-command", "-c", "-encodedcommand", "-ec", "-enc", "-e"}, script={"-file", "-f"}, ci=True,
        rest_code=True, first="code")),
    (re.compile(r"pwsh(?:-preview)?"), _Options(
        value={"-executionpolicy", "-ep", "-ex", "-workingdirectory", "-wd", "-configurationname", "-outputformat",
               "-of", "-inputformat", "-if", "-windowstyle", "-w", "-settingsfile", "-custompipename"},
        code={"-command", "-c", "-encodedcommand", "-ec", "-enc", "-e"}, script={"-file", "-f"}, ci=True,
        rest_code=True)),
    (re.compile(r"cmd"), _Options(code={"/c", "/k", "/r"}, ci=True, rest_code=True)),
    (re.compile(r"ssh|rsh|plink|autossh"), _Options(
        value={"-p", "-i", "-l", "-o", "-F", "-J", "-L", "-R", "-D", "-b", "-c", "-e", "-E", "-I", "-m", "-O", "-Q",
               "-S", "-W", "-w", "-B", "-P", "-pw"}, first="host")),
    (re.compile(r"su"), _Options(value={"-s", "--shell", "-g", "--group", "-G", "--supp-group", "-w"},
                                 code={"-c", "--command", "--session-command"}, first="user")),
    (re.compile(r"watch"), _Options(value={"-n", "--interval", "-d"}, first="command")),
    # 會執行 shell 跳脫（GNU sed 的 `e`、sqlite3 的 `.shell`、psql／mysql 的 `\!`）的程式碼直譯器
    # Code interpreters with shell escapes (GNU sed's `e`, sqlite3's `.shell`, psql / mysql's `\!`)
    (re.compile(r"g?sed"), _Options(value={"-l", "--line-length"}, code={"-e", "--expression"},
                                    script={"-f", "--file"}, first="code")),
    (re.compile(r"sqlite3?"), _Options(value={"-separator", "-newline", "-nullvalue", "-vfs", "-maxsize", "-mmap"},
                                       code={"-cmd"}, script={"-init"}, first="host")),
    (re.compile(r"psql"), _Options(value={"-d", "--dbname", "-h", "--host", "-p", "--port", "-U", "--username", "-v",
                                          "--set", "--variable", "-o", "--output", "-L", "--log-file", "-P", "--pset",
                                          "-F", "-R", "-T"},
                                   code={"-c", "--command"}, script={"-f", "--file"}, first="skip")),
    (re.compile(r"mysql|mariadb"), _Options(value={"-u", "--user", "-h", "--host", "-P", "--port", "-D", "--database",
                                                   "-S", "--socket", "--default-character-set"},
                                            code={"-e", "--execute"}, first="skip")),
]
# git 的全域選項（子命令之前）中帶值者；`-c` 的值能設定會執行命令的設定（`core.sshCommand`、`alias.x=!cmd`）
# git's value-taking global options (before the subcommand); a `-c` value can set command-running config
# (`core.sshCommand`, `alias.x=!cmd`)
_GIT_GLOBAL_VALUES = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env",
                      "--super-prefix", "--list-cmds"}
# git 子命令中值是要執行之命令的選項 ／ git subcommand options whose value is a command to run
_GIT_COMMAND_OPTIONS = ("--upload-pack", "--receive-pack", "--exec")
# 只是包住另一個程式的前綴（真正的程式在後面的元素）：`/usr/bin/env python3`、`sudo -u bob bash`、`timeout -s KILL 5 sh`
# Prefixes that only wrap another program (the real program is a later element): `/usr/bin/env python3`,
# `sudo -u bob bash`, `timeout -s KILL 5 sh`
_WRAPPERS: Dict[str, _Options] = {
    "env": _Options(value={"-u", "--unset", "-C", "--chdir"}, split={"-S", "--split-string"}, assign=True),
    "sudo": _Options(value={"-u", "--user", "-g", "--group", "-C", "--close-from", "-D", "--chdir", "-h", "--host",
                            "-p", "--prompt", "-r", "--role", "-t", "--type", "-U", "--other-user", "-T",
                            "--command-timeout", "-R", "--chroot"}),
    "doas": _Options(value={"-u", "-C"}),
    "nohup": _Options(), "setsid": _Options(), "unbuffer": _Options(), "busybox": _Options(),
    "exec": _Options(value={"-a"}),
    "time": _Options(value={"-f", "--format", "-o", "--output"}),
    "timeout": _Options(value={"-s", "--signal", "-k", "--kill-after"}, positionals=1),
    "nice": _Options(value={"-n", "--adjustment"}, numeric=True),
    "ionice": _Options(value={"-c", "--class", "-n", "--classdata", "-p", "--pid", "-P", "--pgid", "-u", "--uid"}),
    "stdbuf": _Options(value={"-i", "-o", "-e", "--input", "--output", "--error"}),
    "chrt": _Options(positionals=1),
    "taskset": _Options(positionals=1),
    "chroot": _Options(value={"--userspec", "--groups"}, positionals=1),
    "runuser": _Options(value={"-u", "--user", "-g", "--group", "-G", "--supp-group", "-s", "--shell", "-w",
                               "--whitelist-environment"}, code={"-c", "--command"}),
    "caffeinate": _Options(value={"-t", "-w"}),
    "xargs": _Options(value={"-I", "-n", "--max-args", "-P", "--max-procs", "-d", "--delimiter", "-a", "--arg-file",
                             "-E", "-s", "--max-chars", "-L", "--max-lines", "--process-slot-var", "--replace"},
                      replace={"-I", "--replace", "-i"}),
    "flock": _Options(value={"-w", "--wait", "--timeout", "-E", "--conflict-exit-code"}, code={"-c", "--command"},
                      positionals=1),
    "strace": _Options(value={"-e", "-o", "-p", "-s", "-u", "-E", "-a", "-b", "-I", "-O", "-P", "-S", "-X",
                              "--output", "--attach", "--user", "--env"}),
    "ltrace": _Options(value={"-e", "-o", "-p", "-s", "-u", "-n", "-a", "-A", "-D", "-l", "-L", "-w"}),
    "command": _Options(lookup={"-v", "-V"}),
    # `script` 只在 `-c` 時執行命令（其餘位置引數是記錄檔） ／ `script` only runs a command with `-c` (positionals are the log file)
    "script": _Options(value={"-t", "--timing", "-I", "--log-in", "-O", "--log-out", "-B", "--log-io", "-T",
                              "--log-timing", "-m", "--logging-format", "-E", "--echo"},
                       code={"-c", "--command"}, first="none"),
    "uvx": _Options(value={"--from", "--with", "--with-editable", "--with-requirements", "--python", "-p", "--index",
                           "--index-url", "--extra-index-url", "--default-index", "--find-links", "-f", "--directory",
                           "--cache-dir", "--config-file", "--color"}),
    "npx": _Options(value={"-p", "--package", "--registry", "--cache", "-w", "--workspace"},
                    code={"-c", "--call"}),
    "bunx": _Options(value={"-p", "--package"}),
}
_DOCKER_EXEC = _Options(value={"-e", "--env", "--env-file", "-u", "--user", "-w", "--workdir", "--detach-keys"},
                        positionals=1)
_DOCKER_RUN = _Options(
    value={"-a", "-c", "-e", "-h", "-l", "-m", "-p", "-u", "-v", "-w"}, entrypoint={"--entrypoint"}, long_values=True,
    flags={"--rm", "--init", "--privileged", "--read-only", "--tty", "--interactive", "--detach", "--no-healthcheck",
           "--oom-kill-disable", "--publish-all", "--sig-proxy", "--disable-content-trust", "--quiet", "--help"},
    positionals=1, positional_high=True)
_KUBECTL_EXEC = _Options(value={"-c", "--container", "-n", "--namespace", "--context", "--kubeconfig", "-f",
                                "--filename", "--pod-running-timeout", "--cluster", "--user", "-s", "--server",
                                "--token"}, positionals=1)
_CONDA_RUN = _Options(value={"-n", "--name", "-p", "--prefix", "--cwd"})
# 以子命令執行另一個程式的工具（`uv run`、`docker exec ctr`、`kubectl exec pod --`）；子命令前可以有全域選項
# Tools that run another program through a subcommand (`uv run`, `docker exec ctr`, `kubectl exec pod --`); global
# options may precede the subcommand
_RUNNERS: Dict[str, _Options] = {
    "uv": _Options(value={"--directory", "--project", "--cache-dir", "--config-file", "--color"}, subcommands={
        "run": _Options(value={"--with", "--with-editable", "--with-requirements", "--python", "-p", "--project",
                               "--directory", "--env-file", "--extra", "--group", "--only-group", "--no-group",
                               "--package", "--index", "--index-url", "--default-index", "--extra-index-url",
                               "--find-links", "-f", "--color", "--cache-dir", "--config-file",
                               "--python-preference"}),
        "tool": _Options(subcommands={"run": _WRAPPERS["uvx"]})}),
    "poetry": _Options(value={"-C", "--directory", "-P", "--project"},
                       subcommands={"run": _Options(value={"-C", "--directory", "-P", "--project"})}),
    "pipenv": _Options(subcommands={"run": _Options()}),
    "conda": _Options(subcommands={"run": _CONDA_RUN}),
    "mamba": _Options(subcommands={"run": _CONDA_RUN}),
    "micromamba": _Options(subcommands={"run": _CONDA_RUN}),
    "pdm": _Options(subcommands={"run": _Options(value={"-p", "--project"})}),
    "hatch": _Options(value={"-e", "--env"}, subcommands={"run": _Options()}),
    "pnpm": _Options(value={"-C", "--dir", "--filter", "-F"}, subcommands={
        "exec": _Options(value={"-C", "--dir", "--filter", "-F", "--workspace-concurrency"}),
        "dlx": _Options(value={"--package"})}),
    "yarn": _Options(subcommands={"exec": _Options(), "dlx": _Options(value={"-p", "--package"})}),
    "npm": _Options(subcommands={"exec": _WRAPPERS["npx"], "x": _WRAPPERS["npx"]}),
    "docker": _Options(value={"-H", "--host", "--context", "-c", "--config", "-l", "--log-level"}, subcommands={
        "exec": _DOCKER_EXEC, "run": _DOCKER_RUN, "container": _Options(subcommands={"exec": _DOCKER_EXEC,
                                                                                     "run": _DOCKER_RUN})}),
    "podman": _Options(value={"--url", "--connection", "-c"}, subcommands={
        "exec": _DOCKER_EXEC, "run": _DOCKER_RUN, "container": _Options(subcommands={"exec": _DOCKER_EXEC,
                                                                                     "run": _DOCKER_RUN})}),
    "nerdctl": _Options(value={"-n", "--namespace", "-H", "--host"}, subcommands={"exec": _DOCKER_EXEC,
                                                                                    "run": _DOCKER_RUN}),
    "kubectl": _Options(value={"-n", "--namespace", "--context", "--kubeconfig", "--cluster", "--user", "-s",
                               "--server", "--token"}, subcommands={"exec": _KUBECTL_EXEC}),
    "oc": _Options(value={"-n", "--namespace", "--context", "--kubeconfig"}, subcommands={"exec": _KUBECTL_EXEC}),
}
# `find` 的動作選項：其後到 `;`／`+` 為止是被執行的 argv ／ `find`'s action options: up to `;` / `+` is the argv run
_FIND_EXEC = {"-exec", "-execdir", "-ok", "-okdir"}
_ASSIGNMENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=.*", re.S)
_NUMERIC_OPTION_RE = re.compile(r"-\d+")
