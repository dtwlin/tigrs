# Print an optspec for argparse to handle cmd's options that are independent of any subcommand.
function __fish_tigrs_global_optspecs
    string join \n v/version C/directory= c/config= read-only update-mode debug-frame-stats h/help
end

function __fish_tigrs_needs_command
    # Figure out if the current invocation already has a command.
    set -l cmd (commandline -opc)
    set -e cmd[1]
    argparse -s (__fish_tigrs_global_optspecs) -- $cmd 2>/dev/null
    or return
    if set -q argv[1]
        # Also print the command, so this can be used to figure out what it is.
        echo $argv[1]
        return 1
    end
    return 0
end

function __fish_tigrs_using_subcommand
    set -l cmd (__fish_tigrs_needs_command)
    test -z "$cmd"
    and return 1
    contains -- $cmd[1] $argv
end

complete -c tigrs -n "__fish_tigrs_needs_command" -s C -l directory -d 'Run as if tigrs was started in `<directory>` instead of the current working directory' -r -F
complete -c tigrs -n "__fish_tigrs_needs_command" -s c -l config -d 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)' -r -F
complete -c tigrs -n "__fish_tigrs_needs_command" -s v -l version -d 'Print version'
complete -c tigrs -n "__fish_tigrs_needs_command" -l read-only -d 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)'
complete -c tigrs -n "__fish_tigrs_needs_command" -l update-mode -d 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)'
complete -c tigrs -n "__fish_tigrs_needs_command" -l debug-frame-stats -d 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)'
complete -c tigrs -n "__fish_tigrs_needs_command" -s h -l help -d 'Print help'
complete -c tigrs -n "__fish_tigrs_needs_command" -f -a "main" -d 'Browse commit history with DAG graph and split diff pane (default)'
complete -c tigrs -n "__fish_tigrs_needs_command" -f -a "log" -d 'Browse commit log with full messages and diffstats'
complete -c tigrs -n "__fish_tigrs_needs_command" -f -a "status" -d 'Inspect working tree status; stage, unstage, or discard changes'
complete -c tigrs -n "__fish_tigrs_needs_command" -f -a "show" -d 'Display commit header, diffstat, and patch (defaults to HEAD)'
complete -c tigrs -n "__fish_tigrs_needs_command" -f -a "blame" -d 'Annotate file lines with originating commit, author, and date'
complete -c tigrs -n "__fish_tigrs_needs_command" -f -a "tree" -d 'Browse repository directory tree at a revision (defaults to HEAD)'
complete -c tigrs -n "__fish_tigrs_needs_command" -f -a "blob" -d 'View syntax-highlighted file contents at a revision'
complete -c tigrs -n "__fish_tigrs_needs_command" -f -a "refs" -d 'Browse branches, remote-tracking refs, and tags'
complete -c tigrs -n "__fish_tigrs_needs_command" -f -a "stash" -d 'Browse and inspect Git stash entries'
complete -c tigrs -n "__fish_tigrs_needs_command" -f -a "reflog" -d 'Browse reference log entries (defaults to HEAD)'
complete -c tigrs -n "__fish_tigrs_needs_command" -f -a "grep" -d 'Search tracked files in the working tree for a pattern'
complete -c tigrs -n "__fish_tigrs_needs_command" -f -a "completions" -d 'Generate shell completions (bash, zsh, fish, elvish, powershell)'
complete -c tigrs -n "__fish_tigrs_needs_command" -f -a "man" -d 'Generate the UNIX manual page (tigrs.1) in roff format to stdout'
complete -c tigrs -n "__fish_tigrs_needs_command" -f -a "version" -d 'Print version information'
complete -c tigrs -n "__fish_tigrs_needs_command" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c tigrs -n "__fish_tigrs_using_subcommand main" -s C -l directory -d 'Run as if tigrs was started in `<directory>` instead of the current working directory' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand main" -s c -l config -d 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand main" -l read-only -d 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)'
complete -c tigrs -n "__fish_tigrs_using_subcommand main" -l update-mode -d 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)'
complete -c tigrs -n "__fish_tigrs_using_subcommand main" -l debug-frame-stats -d 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)'
complete -c tigrs -n "__fish_tigrs_using_subcommand main" -s h -l help -d 'Print help'
complete -c tigrs -n "__fish_tigrs_using_subcommand log" -s C -l directory -d 'Run as if tigrs was started in `<directory>` instead of the current working directory' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand log" -s c -l config -d 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand log" -l read-only -d 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)'
complete -c tigrs -n "__fish_tigrs_using_subcommand log" -l update-mode -d 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)'
complete -c tigrs -n "__fish_tigrs_using_subcommand log" -l debug-frame-stats -d 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)'
complete -c tigrs -n "__fish_tigrs_using_subcommand log" -s h -l help -d 'Print help'
complete -c tigrs -n "__fish_tigrs_using_subcommand status" -s C -l directory -d 'Run as if tigrs was started in `<directory>` instead of the current working directory' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand status" -s c -l config -d 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand status" -l read-only -d 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)'
complete -c tigrs -n "__fish_tigrs_using_subcommand status" -l update-mode -d 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)'
complete -c tigrs -n "__fish_tigrs_using_subcommand status" -l debug-frame-stats -d 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)'
complete -c tigrs -n "__fish_tigrs_using_subcommand status" -s h -l help -d 'Print help'
complete -c tigrs -n "__fish_tigrs_using_subcommand show" -s C -l directory -d 'Run as if tigrs was started in `<directory>` instead of the current working directory' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand show" -s c -l config -d 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand show" -l read-only -d 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)'
complete -c tigrs -n "__fish_tigrs_using_subcommand show" -l update-mode -d 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)'
complete -c tigrs -n "__fish_tigrs_using_subcommand show" -l debug-frame-stats -d 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)'
complete -c tigrs -n "__fish_tigrs_using_subcommand show" -s h -l help -d 'Print help'
complete -c tigrs -n "__fish_tigrs_using_subcommand blame" -s C -l directory -d 'Run as if tigrs was started in `<directory>` instead of the current working directory' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand blame" -s c -l config -d 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand blame" -l read-only -d 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)'
complete -c tigrs -n "__fish_tigrs_using_subcommand blame" -l update-mode -d 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)'
complete -c tigrs -n "__fish_tigrs_using_subcommand blame" -l debug-frame-stats -d 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)'
complete -c tigrs -n "__fish_tigrs_using_subcommand blame" -s h -l help -d 'Print help'
complete -c tigrs -n "__fish_tigrs_using_subcommand tree" -s C -l directory -d 'Run as if tigrs was started in `<directory>` instead of the current working directory' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand tree" -s c -l config -d 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand tree" -l read-only -d 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)'
complete -c tigrs -n "__fish_tigrs_using_subcommand tree" -l update-mode -d 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)'
complete -c tigrs -n "__fish_tigrs_using_subcommand tree" -l debug-frame-stats -d 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)'
complete -c tigrs -n "__fish_tigrs_using_subcommand tree" -s h -l help -d 'Print help'
complete -c tigrs -n "__fish_tigrs_using_subcommand blob" -s C -l directory -d 'Run as if tigrs was started in `<directory>` instead of the current working directory' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand blob" -s c -l config -d 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand blob" -l read-only -d 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)'
complete -c tigrs -n "__fish_tigrs_using_subcommand blob" -l update-mode -d 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)'
complete -c tigrs -n "__fish_tigrs_using_subcommand blob" -l debug-frame-stats -d 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)'
complete -c tigrs -n "__fish_tigrs_using_subcommand blob" -s h -l help -d 'Print help'
complete -c tigrs -n "__fish_tigrs_using_subcommand refs" -s C -l directory -d 'Run as if tigrs was started in `<directory>` instead of the current working directory' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand refs" -s c -l config -d 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand refs" -l read-only -d 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)'
complete -c tigrs -n "__fish_tigrs_using_subcommand refs" -l update-mode -d 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)'
complete -c tigrs -n "__fish_tigrs_using_subcommand refs" -l debug-frame-stats -d 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)'
complete -c tigrs -n "__fish_tigrs_using_subcommand refs" -s h -l help -d 'Print help'
complete -c tigrs -n "__fish_tigrs_using_subcommand stash" -s C -l directory -d 'Run as if tigrs was started in `<directory>` instead of the current working directory' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand stash" -s c -l config -d 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand stash" -l read-only -d 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)'
complete -c tigrs -n "__fish_tigrs_using_subcommand stash" -l update-mode -d 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)'
complete -c tigrs -n "__fish_tigrs_using_subcommand stash" -l debug-frame-stats -d 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)'
complete -c tigrs -n "__fish_tigrs_using_subcommand stash" -s h -l help -d 'Print help'
complete -c tigrs -n "__fish_tigrs_using_subcommand reflog" -s C -l directory -d 'Run as if tigrs was started in `<directory>` instead of the current working directory' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand reflog" -s c -l config -d 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand reflog" -l read-only -d 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)'
complete -c tigrs -n "__fish_tigrs_using_subcommand reflog" -l update-mode -d 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)'
complete -c tigrs -n "__fish_tigrs_using_subcommand reflog" -l debug-frame-stats -d 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)'
complete -c tigrs -n "__fish_tigrs_using_subcommand reflog" -s h -l help -d 'Print help'
complete -c tigrs -n "__fish_tigrs_using_subcommand grep" -s C -l directory -d 'Run as if tigrs was started in `<directory>` instead of the current working directory' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand grep" -s c -l config -d 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand grep" -l read-only -d 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)'
complete -c tigrs -n "__fish_tigrs_using_subcommand grep" -l update-mode -d 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)'
complete -c tigrs -n "__fish_tigrs_using_subcommand grep" -l debug-frame-stats -d 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)'
complete -c tigrs -n "__fish_tigrs_using_subcommand grep" -s h -l help -d 'Print help'
complete -c tigrs -n "__fish_tigrs_using_subcommand completions" -s s -l shell -d 'Target shell (bash, zsh, fish, elvish, powershell)' -r
complete -c tigrs -n "__fish_tigrs_using_subcommand completions" -s C -l directory -d 'Run as if tigrs was started in `<directory>` instead of the current working directory' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand completions" -s c -l config -d 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand completions" -l read-only -d 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)'
complete -c tigrs -n "__fish_tigrs_using_subcommand completions" -l update-mode -d 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)'
complete -c tigrs -n "__fish_tigrs_using_subcommand completions" -l debug-frame-stats -d 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)'
complete -c tigrs -n "__fish_tigrs_using_subcommand completions" -s h -l help -d 'Print help'
complete -c tigrs -n "__fish_tigrs_using_subcommand man" -s C -l directory -d 'Run as if tigrs was started in `<directory>` instead of the current working directory' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand man" -s c -l config -d 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand man" -l read-only -d 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)'
complete -c tigrs -n "__fish_tigrs_using_subcommand man" -l update-mode -d 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)'
complete -c tigrs -n "__fish_tigrs_using_subcommand man" -l debug-frame-stats -d 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)'
complete -c tigrs -n "__fish_tigrs_using_subcommand man" -s h -l help -d 'Print help'
complete -c tigrs -n "__fish_tigrs_using_subcommand version" -s C -l directory -d 'Run as if tigrs was started in `<directory>` instead of the current working directory' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand version" -s c -l config -d 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)' -r -F
complete -c tigrs -n "__fish_tigrs_using_subcommand version" -l read-only -d 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)'
complete -c tigrs -n "__fish_tigrs_using_subcommand version" -l update-mode -d 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)'
complete -c tigrs -n "__fish_tigrs_using_subcommand version" -l debug-frame-stats -d 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)'
complete -c tigrs -n "__fish_tigrs_using_subcommand version" -s h -l help -d 'Print help'
complete -c tigrs -n "__fish_tigrs_using_subcommand help; and not __fish_seen_subcommand_from main log status show blame tree blob refs stash reflog grep completions man version help" -f -a "main" -d 'Browse commit history with DAG graph and split diff pane (default)'
complete -c tigrs -n "__fish_tigrs_using_subcommand help; and not __fish_seen_subcommand_from main log status show blame tree blob refs stash reflog grep completions man version help" -f -a "log" -d 'Browse commit log with full messages and diffstats'
complete -c tigrs -n "__fish_tigrs_using_subcommand help; and not __fish_seen_subcommand_from main log status show blame tree blob refs stash reflog grep completions man version help" -f -a "status" -d 'Inspect working tree status; stage, unstage, or discard changes'
complete -c tigrs -n "__fish_tigrs_using_subcommand help; and not __fish_seen_subcommand_from main log status show blame tree blob refs stash reflog grep completions man version help" -f -a "show" -d 'Display commit header, diffstat, and patch (defaults to HEAD)'
complete -c tigrs -n "__fish_tigrs_using_subcommand help; and not __fish_seen_subcommand_from main log status show blame tree blob refs stash reflog grep completions man version help" -f -a "blame" -d 'Annotate file lines with originating commit, author, and date'
complete -c tigrs -n "__fish_tigrs_using_subcommand help; and not __fish_seen_subcommand_from main log status show blame tree blob refs stash reflog grep completions man version help" -f -a "tree" -d 'Browse repository directory tree at a revision (defaults to HEAD)'
complete -c tigrs -n "__fish_tigrs_using_subcommand help; and not __fish_seen_subcommand_from main log status show blame tree blob refs stash reflog grep completions man version help" -f -a "blob" -d 'View syntax-highlighted file contents at a revision'
complete -c tigrs -n "__fish_tigrs_using_subcommand help; and not __fish_seen_subcommand_from main log status show blame tree blob refs stash reflog grep completions man version help" -f -a "refs" -d 'Browse branches, remote-tracking refs, and tags'
complete -c tigrs -n "__fish_tigrs_using_subcommand help; and not __fish_seen_subcommand_from main log status show blame tree blob refs stash reflog grep completions man version help" -f -a "stash" -d 'Browse and inspect Git stash entries'
complete -c tigrs -n "__fish_tigrs_using_subcommand help; and not __fish_seen_subcommand_from main log status show blame tree blob refs stash reflog grep completions man version help" -f -a "reflog" -d 'Browse reference log entries (defaults to HEAD)'
complete -c tigrs -n "__fish_tigrs_using_subcommand help; and not __fish_seen_subcommand_from main log status show blame tree blob refs stash reflog grep completions man version help" -f -a "grep" -d 'Search tracked files in the working tree for a pattern'
complete -c tigrs -n "__fish_tigrs_using_subcommand help; and not __fish_seen_subcommand_from main log status show blame tree blob refs stash reflog grep completions man version help" -f -a "completions" -d 'Generate shell completions (bash, zsh, fish, elvish, powershell)'
complete -c tigrs -n "__fish_tigrs_using_subcommand help; and not __fish_seen_subcommand_from main log status show blame tree blob refs stash reflog grep completions man version help" -f -a "man" -d 'Generate the UNIX manual page (tigrs.1) in roff format to stdout'
complete -c tigrs -n "__fish_tigrs_using_subcommand help; and not __fish_seen_subcommand_from main log status show blame tree blob refs stash reflog grep completions man version help" -f -a "version" -d 'Print version information'
complete -c tigrs -n "__fish_tigrs_using_subcommand help; and not __fish_seen_subcommand_from main log status show blame tree blob refs stash reflog grep completions man version help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
