Add-Type -AssemblyName System.Drawing

function New-RoundedPath([float]$x, [float]$y, [float]$w, [float]$h, [float]$r) {
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = 2 * $r
    $path.AddArc($x, $y, $d, $d, 180, 90)
    $path.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
    $path.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
    $path.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    return $path
}

function Draw-SentinelLogo([int]$size) {
    $bitmap = New-Object System.Drawing.Bitmap($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bitmap)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)

    $scale = $size / 512.0
    $g.ScaleTransform($scale, $scale)
    $background = New-RoundedPath 2 2 508 508 110
    $bgBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 12, 20, 31))
    $g.FillPath($bgBrush, $background)
    $borderPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 37, 60, 77), 4)
    $g.DrawPath($borderPen, $background)

    $shield = New-Object System.Drawing.Drawing2D.GraphicsPath
    $shield.StartFigure()
    $shield.AddLine(256, 69, 401, 123)
    $shield.AddLine(401, 123, 382, 267)
    $shield.AddBezier(382, 267, 379, 344, 326, 414, 256, 451)
    $shield.AddBezier(256, 451, 186, 414, 133, 344, 130, 267)
    $shield.AddLine(130, 267, 111, 123)
    $shield.CloseFigure()

    $glowPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(44, 57, 219, 222), 31)
    $glowPen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
    $g.DrawPath($glowPen, $shield)
    $coreBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush([System.Drawing.Point]::new(160, 130), [System.Drawing.Point]::new(350, 400), [System.Drawing.Color]::FromArgb(255, 24, 59, 74), [System.Drawing.Color]::FromArgb(255, 19, 42, 56))
    $g.FillPath($coreBrush, $shield)
    $shieldPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 58, 220, 222), 19)
    $shieldPen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
    $g.DrawPath($shieldPen, $shield)

    $pulse = New-Object System.Drawing.Drawing2D.GraphicsPath
    $pulse.StartFigure()
    $pulse.AddLine(158, 267, 216, 267)
    $pulse.AddLine(216, 267, 255, 194)
    $pulse.AddLine(255, 194, 303, 320)
    $pulse.AddLine(303, 320, 340, 250)
    $pulse.AddLine(340, 250, 382, 250)
    $pulsePen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 230, 251, 250), 22)
    $pulsePen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $pulsePen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    $pulsePen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
    $g.DrawPath($pulsePen, $pulse)

    $mint = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 110, 244, 195))
    $white = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 244, 255, 253))
    $g.FillEllipse($mint, 365, 233, 34, 34)
    $g.FillEllipse($white, 377, 245, 10, 10)

    $g.Dispose()
    return $bitmap
}

$assetDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$png = Draw-SentinelLogo 512
$png.Save((Join-Path $assetDir 'sentinel-logo.png'), [System.Drawing.Imaging.ImageFormat]::Png)
$png.Dispose()

$iconBitmap = Draw-SentinelLogo 64
$handle = $iconBitmap.GetHicon()
$icon = [System.Drawing.Icon]::FromHandle($handle)
$stream = [System.IO.File]::Create((Join-Path $assetDir 'sentinel.ico'))
$icon.Save($stream)
$stream.Dispose()
$icon.Dispose()
$iconBitmap.Dispose()
