param([string]$Python = "python")
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Drawing
$root = $PSScriptRoot
$demo = Join-Path $root "demo"
New-Item -ItemType Directory -Force -Path $demo | Out-Null
Push-Location $root
try {
    $output = & $Python report.py samples/linux_auth.log --format linux --year 2026 --output reports
    if ($LASTEXITCODE -ne 0) { throw "Report command failed" }
    function Save-TerminalView {
        param([string]$Title, [string[]]$Lines, [string]$Path)
        $bitmap = [System.Drawing.Bitmap]::new(1240, [Math]::Max(250, 110 + 30 * $Lines.Length))
        $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
        $font = [System.Drawing.Font]::new("Consolas", 16)
        $brush = [System.Drawing.SolidBrush]::new([System.Drawing.Color]::FromArgb(225, 234, 245))
        $accent = [System.Drawing.SolidBrush]::new([System.Drawing.Color]::FromArgb(92, 211, 174))
        try {
            $graphics.Clear([System.Drawing.Color]::FromArgb(19, 27, 39))
            $graphics.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::ClearTypeGridFit
            $graphics.DrawString($Title, $font, $accent, 24, 20)
            for ($i = 0; $i -lt $Lines.Length; $i++) {
                $graphics.DrawString($Lines[$i], $font, $brush, 24, (65 + 30 * $i))
            }
            $bitmap.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png)
        } finally {
            $accent.Dispose()
            $brush.Dispose()
            $font.Dispose()
            $graphics.Dispose()
            $bitmap.Dispose()
        }
    }
    Save-TerminalView "LogSentry | Linux authentication analysis" (@("python report.py samples/linux_auth.log --format linux --year 2026") + @($output)) (Join-Path $demo "01-linux-analysis.png")
    $report = Get-Content -LiteralPath "reports/alerts.json"
    Save-TerminalView "LogSentry | Exported alerts.json" @($report) (Join-Path $demo "02-json-report.png")
} finally {
    Pop-Location
}
