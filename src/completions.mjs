export function generateCompletion(shell) {
  const s = String(shell || '').toLowerCase();
  const flags = 'compose --port --json --sarif --topology-json --share --ufw-fix --nft-fix --fail-on --no-color --quiet --mcp --version --help completion';
  if (s === 'bash') {
    return '_portwhy_completions() {\n  local cur="\${COMP_WORDS[COMP_CWORD]}"\n  COMPREPLY=( $(compgen -W "' + flags + '" -f -- "$cur") )\n}\ncomplete -F _portwhy_completions portwhy\n';
  }
  if (s === 'zsh') return '#compdef portwhy\n_arguments "*:options:(' + flags + ')"\n';
  if (s === 'fish') return 'complete -c portwhy -f\ncomplete -c portwhy -a "compose" -d "Audit docker-compose.yml ports"\ncomplete -c portwhy -a "completion" -d "Print shell completion"\ncomplete -c portwhy -l ufw-fix -d "Print DOCKER-USER rules"\ncomplete -c portwhy -l sarif -d "Emit SARIF 2.1.0 report"\n';
  if (s === 'pwsh' || s === 'powershell') return 'Register-ArgumentCompleter -Native -CommandName portwhy -ScriptBlock {\n  param($wordToComplete, $commandAst, $cursorPosition)\n  @(\'compose\',\'completion\',\'--ufw-fix\',\'--nft-fix\',\'--sarif\',\'--json\',\'--topology-json\',\'--share\',\'--no-color\',\'--mcp\',\'--help\') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object { [System.Management.Automation.CompletionResult]::new($_, $_, \'ParameterValue\', $_) }\n}\n';
  throw new Error('Unsupported shell "' + shell + '". Choose bash, zsh, fish, or pwsh.');
}
