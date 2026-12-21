
use builtin;
use str;

set edit:completion:arg-completer[tigrs] = {|@words|
    fn spaces {|n|
        builtin:repeat $n ' ' | str:join ''
    }
    fn cand {|text desc|
        edit:complex-candidate $text &display=$text' '(spaces (- 14 (wcswidth $text)))$desc
    }
    var command = 'tigrs'
    for word $words[1..-1] {
        if (str:has-prefix $word '-') {
            break
        }
        set command = $command';'$word
    }
    var completions = [
        &'tigrs'= {
            cand -C 'Run as if tigrs was started in `<directory>` instead of the current working directory'
            cand --directory 'Run as if tigrs was started in `<directory>` instead of the current working directory'
            cand -c 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)'
            cand --config 'Optional configuration file path (defaults to ~/.config/tigrs/config.toml)'
            cand --lang 'Override UI display language for this session (auto, en, zh-CN, zh-TW, es, ja, fr, de, pt-BR)'
            cand -v 'Print version'
            cand --version 'Print version'
            cand --read-only 'Launch in read-only mode (disables staging, reverting, editor, and shell mutations)'
            cand --update-mode 'Launch with repository update mode enabled (default; overrides general.read_only = true in config.toml)'
            cand --mouse 'Enable mouse support for this session (default; overrides general.mouse = false in config.toml)'
            cand --no-mouse 'Disable mouse support for this session (overrides general.mouse = true in config.toml)'
            cand --debug-frame-stats 'Hidden debug flag to log per-frame rendering metrics (bytes, duration µs, dirty rows)'
            cand -h 'Print help'
            cand --help 'Print help'
            cand main 'Browse commit history with DAG graph and split diff pane (default)'
            cand log 'Browse commit log with full messages and diffstats'
            cand status 'Inspect working tree status; stage, unstage, or discard changes'
            cand show 'Display commit header, diffstat, and patch (defaults to HEAD)'
            cand blame 'Annotate file lines with originating commit, author, and date'
            cand tree 'Browse repository directory tree at a revision (defaults to HEAD)'
            cand blob 'View syntax-highlighted file contents at a revision'
            cand refs 'Browse branches, remote-tracking refs, and tags'
            cand stash 'Browse and inspect Git stash entries'
            cand reflog 'Browse reference log entries (defaults to HEAD)'
            cand grep 'Search tracked files in the working tree for a pattern'
            cand completions 'Generate shell completions (bash, zsh, fish, elvish, powershell)'
            cand man 'Generate the UNIX manual page (tigrs.1) in roff format to stdout'
            cand version 'Print version information'
            cand help 'Print this message or the help of the given subcommand(s)'
        }
        &'tigrs;main'= {
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'tigrs;log'= {
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'tigrs;status'= {
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'tigrs;show'= {
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'tigrs;blame'= {
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'tigrs;tree'= {
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'tigrs;blob'= {
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'tigrs;refs'= {
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'tigrs;stash'= {
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'tigrs;reflog'= {
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'tigrs;grep'= {
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'tigrs;completions'= {
            cand -s 'Target shell (bash, zsh, fish, elvish, powershell)'
            cand --shell 'Target shell (bash, zsh, fish, elvish, powershell)'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'tigrs;man'= {
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'tigrs;version'= {
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'tigrs;help'= {
            cand main 'Browse commit history with DAG graph and split diff pane (default)'
            cand log 'Browse commit log with full messages and diffstats'
            cand status 'Inspect working tree status; stage, unstage, or discard changes'
            cand show 'Display commit header, diffstat, and patch (defaults to HEAD)'
            cand blame 'Annotate file lines with originating commit, author, and date'
            cand tree 'Browse repository directory tree at a revision (defaults to HEAD)'
            cand blob 'View syntax-highlighted file contents at a revision'
            cand refs 'Browse branches, remote-tracking refs, and tags'
            cand stash 'Browse and inspect Git stash entries'
            cand reflog 'Browse reference log entries (defaults to HEAD)'
            cand grep 'Search tracked files in the working tree for a pattern'
            cand completions 'Generate shell completions (bash, zsh, fish, elvish, powershell)'
            cand man 'Generate the UNIX manual page (tigrs.1) in roff format to stdout'
            cand version 'Print version information'
            cand help 'Print this message or the help of the given subcommand(s)'
        }
        &'tigrs;help;main'= {
        }
        &'tigrs;help;log'= {
        }
        &'tigrs;help;status'= {
        }
        &'tigrs;help;show'= {
        }
        &'tigrs;help;blame'= {
        }
        &'tigrs;help;tree'= {
        }
        &'tigrs;help;blob'= {
        }
        &'tigrs;help;refs'= {
        }
        &'tigrs;help;stash'= {
        }
        &'tigrs;help;reflog'= {
        }
        &'tigrs;help;grep'= {
        }
        &'tigrs;help;completions'= {
        }
        &'tigrs;help;man'= {
        }
        &'tigrs;help;version'= {
        }
        &'tigrs;help;help'= {
        }
    ]
    $completions[$command]
}
