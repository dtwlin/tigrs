
using namespace System.Management.Automation
using namespace System.Management.Automation.Language

Register-ArgumentCompleter -Native -CommandName 'tigrs' -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)

    $commandElements = $commandAst.CommandElements
    $command = @(
        'tigrs'
        for ($i = 1; $i -lt $commandElements.Count; $i++) {
            $element = $commandElements[$i]
            if ($element -isnot [StringConstantExpressionAst] -or
                $element.StringConstantType -ne [StringConstantType]::BareWord -or
                $element.Value.StartsWith('-') -or
                $element.Value -eq $wordToComplete) {
                break
        }
        $element.Value
    }) -join ';'

    $completions = @(switch ($command) {
        'tigrs' {
            [CompletionResult]::new('-C', '-C ', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('--directory', '--directory', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('-c', '-c', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--config', '--config', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('-v', '-v', [CompletionResultType]::ParameterName, 'Print version')
            [CompletionResult]::new('--version', '--version', [CompletionResultType]::ParameterName, 'Print version')
            [CompletionResult]::new('--read-only', '--read-only', [CompletionResultType]::ParameterName, 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)')
            [CompletionResult]::new('--update-mode', '--update-mode', [CompletionResultType]::ParameterName, 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)')
            [CompletionResult]::new('--debug-frame-stats', '--debug-frame-stats', [CompletionResultType]::ParameterName, 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('main', 'main', [CompletionResultType]::ParameterValue, 'Browse commit history with DAG graph and split diff pane (default)')
            [CompletionResult]::new('log', 'log', [CompletionResultType]::ParameterValue, 'Browse commit log with full messages and diffstats')
            [CompletionResult]::new('status', 'status', [CompletionResultType]::ParameterValue, 'Inspect working tree status; stage, unstage, or discard changes')
            [CompletionResult]::new('show', 'show', [CompletionResultType]::ParameterValue, 'Display commit header, diffstat, and patch (defaults to HEAD)')
            [CompletionResult]::new('blame', 'blame', [CompletionResultType]::ParameterValue, 'Annotate file lines with originating commit, author, and date')
            [CompletionResult]::new('tree', 'tree', [CompletionResultType]::ParameterValue, 'Browse repository directory tree at a revision (defaults to HEAD)')
            [CompletionResult]::new('blob', 'blob', [CompletionResultType]::ParameterValue, 'View syntax-highlighted file contents at a revision')
            [CompletionResult]::new('refs', 'refs', [CompletionResultType]::ParameterValue, 'Browse branches, remote-tracking refs, and tags')
            [CompletionResult]::new('stash', 'stash', [CompletionResultType]::ParameterValue, 'Browse and inspect Git stash entries')
            [CompletionResult]::new('reflog', 'reflog', [CompletionResultType]::ParameterValue, 'Browse reference log entries (defaults to HEAD)')
            [CompletionResult]::new('grep', 'grep', [CompletionResultType]::ParameterValue, 'Search tracked files in the working tree for a pattern')
            [CompletionResult]::new('completions', 'completions', [CompletionResultType]::ParameterValue, 'Generate shell completions (bash, zsh, fish, elvish, powershell)')
            [CompletionResult]::new('man', 'man', [CompletionResultType]::ParameterValue, 'Generate the UNIX manual page (tigrs.1) in roff format to stdout')
            [CompletionResult]::new('version', 'version', [CompletionResultType]::ParameterValue, 'Print version information')
            [CompletionResult]::new('help', 'help', [CompletionResultType]::ParameterValue, 'Print this message or the help of the given subcommand(s)')
            break
        }
        'tigrs;main' {
            [CompletionResult]::new('-C', '-C ', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('--directory', '--directory', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('-c', '-c', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--config', '--config', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--read-only', '--read-only', [CompletionResultType]::ParameterName, 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)')
            [CompletionResult]::new('--update-mode', '--update-mode', [CompletionResultType]::ParameterName, 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)')
            [CompletionResult]::new('--debug-frame-stats', '--debug-frame-stats', [CompletionResultType]::ParameterName, 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'tigrs;log' {
            [CompletionResult]::new('-C', '-C ', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('--directory', '--directory', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('-c', '-c', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--config', '--config', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--read-only', '--read-only', [CompletionResultType]::ParameterName, 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)')
            [CompletionResult]::new('--update-mode', '--update-mode', [CompletionResultType]::ParameterName, 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)')
            [CompletionResult]::new('--debug-frame-stats', '--debug-frame-stats', [CompletionResultType]::ParameterName, 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'tigrs;status' {
            [CompletionResult]::new('-C', '-C ', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('--directory', '--directory', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('-c', '-c', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--config', '--config', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--read-only', '--read-only', [CompletionResultType]::ParameterName, 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)')
            [CompletionResult]::new('--update-mode', '--update-mode', [CompletionResultType]::ParameterName, 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)')
            [CompletionResult]::new('--debug-frame-stats', '--debug-frame-stats', [CompletionResultType]::ParameterName, 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'tigrs;show' {
            [CompletionResult]::new('-C', '-C ', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('--directory', '--directory', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('-c', '-c', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--config', '--config', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--read-only', '--read-only', [CompletionResultType]::ParameterName, 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)')
            [CompletionResult]::new('--update-mode', '--update-mode', [CompletionResultType]::ParameterName, 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)')
            [CompletionResult]::new('--debug-frame-stats', '--debug-frame-stats', [CompletionResultType]::ParameterName, 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'tigrs;blame' {
            [CompletionResult]::new('-C', '-C ', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('--directory', '--directory', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('-c', '-c', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--config', '--config', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--read-only', '--read-only', [CompletionResultType]::ParameterName, 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)')
            [CompletionResult]::new('--update-mode', '--update-mode', [CompletionResultType]::ParameterName, 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)')
            [CompletionResult]::new('--debug-frame-stats', '--debug-frame-stats', [CompletionResultType]::ParameterName, 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'tigrs;tree' {
            [CompletionResult]::new('-C', '-C ', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('--directory', '--directory', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('-c', '-c', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--config', '--config', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--read-only', '--read-only', [CompletionResultType]::ParameterName, 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)')
            [CompletionResult]::new('--update-mode', '--update-mode', [CompletionResultType]::ParameterName, 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)')
            [CompletionResult]::new('--debug-frame-stats', '--debug-frame-stats', [CompletionResultType]::ParameterName, 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'tigrs;blob' {
            [CompletionResult]::new('-C', '-C ', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('--directory', '--directory', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('-c', '-c', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--config', '--config', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--read-only', '--read-only', [CompletionResultType]::ParameterName, 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)')
            [CompletionResult]::new('--update-mode', '--update-mode', [CompletionResultType]::ParameterName, 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)')
            [CompletionResult]::new('--debug-frame-stats', '--debug-frame-stats', [CompletionResultType]::ParameterName, 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'tigrs;refs' {
            [CompletionResult]::new('-C', '-C ', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('--directory', '--directory', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('-c', '-c', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--config', '--config', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--read-only', '--read-only', [CompletionResultType]::ParameterName, 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)')
            [CompletionResult]::new('--update-mode', '--update-mode', [CompletionResultType]::ParameterName, 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)')
            [CompletionResult]::new('--debug-frame-stats', '--debug-frame-stats', [CompletionResultType]::ParameterName, 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'tigrs;stash' {
            [CompletionResult]::new('-C', '-C ', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('--directory', '--directory', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('-c', '-c', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--config', '--config', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--read-only', '--read-only', [CompletionResultType]::ParameterName, 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)')
            [CompletionResult]::new('--update-mode', '--update-mode', [CompletionResultType]::ParameterName, 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)')
            [CompletionResult]::new('--debug-frame-stats', '--debug-frame-stats', [CompletionResultType]::ParameterName, 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'tigrs;reflog' {
            [CompletionResult]::new('-C', '-C ', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('--directory', '--directory', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('-c', '-c', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--config', '--config', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--read-only', '--read-only', [CompletionResultType]::ParameterName, 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)')
            [CompletionResult]::new('--update-mode', '--update-mode', [CompletionResultType]::ParameterName, 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)')
            [CompletionResult]::new('--debug-frame-stats', '--debug-frame-stats', [CompletionResultType]::ParameterName, 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'tigrs;grep' {
            [CompletionResult]::new('-C', '-C ', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('--directory', '--directory', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('-c', '-c', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--config', '--config', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--read-only', '--read-only', [CompletionResultType]::ParameterName, 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)')
            [CompletionResult]::new('--update-mode', '--update-mode', [CompletionResultType]::ParameterName, 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)')
            [CompletionResult]::new('--debug-frame-stats', '--debug-frame-stats', [CompletionResultType]::ParameterName, 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'tigrs;completions' {
            [CompletionResult]::new('-s', '-s', [CompletionResultType]::ParameterName, 'Target shell (bash, zsh, fish, elvish, powershell)')
            [CompletionResult]::new('--shell', '--shell', [CompletionResultType]::ParameterName, 'Target shell (bash, zsh, fish, elvish, powershell)')
            [CompletionResult]::new('-C', '-C ', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('--directory', '--directory', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('-c', '-c', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--config', '--config', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--read-only', '--read-only', [CompletionResultType]::ParameterName, 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)')
            [CompletionResult]::new('--update-mode', '--update-mode', [CompletionResultType]::ParameterName, 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)')
            [CompletionResult]::new('--debug-frame-stats', '--debug-frame-stats', [CompletionResultType]::ParameterName, 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'tigrs;man' {
            [CompletionResult]::new('-C', '-C ', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('--directory', '--directory', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('-c', '-c', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--config', '--config', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--read-only', '--read-only', [CompletionResultType]::ParameterName, 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)')
            [CompletionResult]::new('--update-mode', '--update-mode', [CompletionResultType]::ParameterName, 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)')
            [CompletionResult]::new('--debug-frame-stats', '--debug-frame-stats', [CompletionResultType]::ParameterName, 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'tigrs;version' {
            [CompletionResult]::new('-C', '-C ', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('--directory', '--directory', [CompletionResultType]::ParameterName, 'Run as if tigrs was started in `<directory>` instead of the current working directory')
            [CompletionResult]::new('-c', '-c', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--config', '--config', [CompletionResultType]::ParameterName, 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)')
            [CompletionResult]::new('--read-only', '--read-only', [CompletionResultType]::ParameterName, 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)')
            [CompletionResult]::new('--update-mode', '--update-mode', [CompletionResultType]::ParameterName, 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)')
            [CompletionResult]::new('--debug-frame-stats', '--debug-frame-stats', [CompletionResultType]::ParameterName, 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'tigrs;help' {
            [CompletionResult]::new('main', 'main', [CompletionResultType]::ParameterValue, 'Browse commit history with DAG graph and split diff pane (default)')
            [CompletionResult]::new('log', 'log', [CompletionResultType]::ParameterValue, 'Browse commit log with full messages and diffstats')
            [CompletionResult]::new('status', 'status', [CompletionResultType]::ParameterValue, 'Inspect working tree status; stage, unstage, or discard changes')
            [CompletionResult]::new('show', 'show', [CompletionResultType]::ParameterValue, 'Display commit header, diffstat, and patch (defaults to HEAD)')
            [CompletionResult]::new('blame', 'blame', [CompletionResultType]::ParameterValue, 'Annotate file lines with originating commit, author, and date')
            [CompletionResult]::new('tree', 'tree', [CompletionResultType]::ParameterValue, 'Browse repository directory tree at a revision (defaults to HEAD)')
            [CompletionResult]::new('blob', 'blob', [CompletionResultType]::ParameterValue, 'View syntax-highlighted file contents at a revision')
            [CompletionResult]::new('refs', 'refs', [CompletionResultType]::ParameterValue, 'Browse branches, remote-tracking refs, and tags')
            [CompletionResult]::new('stash', 'stash', [CompletionResultType]::ParameterValue, 'Browse and inspect Git stash entries')
            [CompletionResult]::new('reflog', 'reflog', [CompletionResultType]::ParameterValue, 'Browse reference log entries (defaults to HEAD)')
            [CompletionResult]::new('grep', 'grep', [CompletionResultType]::ParameterValue, 'Search tracked files in the working tree for a pattern')
            [CompletionResult]::new('completions', 'completions', [CompletionResultType]::ParameterValue, 'Generate shell completions (bash, zsh, fish, elvish, powershell)')
            [CompletionResult]::new('man', 'man', [CompletionResultType]::ParameterValue, 'Generate the UNIX manual page (tigrs.1) in roff format to stdout')
            [CompletionResult]::new('version', 'version', [CompletionResultType]::ParameterValue, 'Print version information')
            [CompletionResult]::new('help', 'help', [CompletionResultType]::ParameterValue, 'Print this message or the help of the given subcommand(s)')
            break
        }
        'tigrs;help;main' {
            break
        }
        'tigrs;help;log' {
            break
        }
        'tigrs;help;status' {
            break
        }
        'tigrs;help;show' {
            break
        }
        'tigrs;help;blame' {
            break
        }
        'tigrs;help;tree' {
            break
        }
        'tigrs;help;blob' {
            break
        }
        'tigrs;help;refs' {
            break
        }
        'tigrs;help;stash' {
            break
        }
        'tigrs;help;reflog' {
            break
        }
        'tigrs;help;grep' {
            break
        }
        'tigrs;help;completions' {
            break
        }
        'tigrs;help;man' {
            break
        }
        'tigrs;help;version' {
            break
        }
        'tigrs;help;help' {
            break
        }
    })

    $completions.Where{ $_.CompletionText -like "$wordToComplete*" } |
        Sort-Object -Property ListItemText
}
