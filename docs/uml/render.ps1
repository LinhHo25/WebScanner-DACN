# Vẽ lại toàn bộ sơ đồ PlantUML thành PNG (chạy cục bộ, không gửi nội dung lên server nào).
# Cần Java. Tải plantuml.jar từ trang Releases chính thức:
#   https://github.com/plantuml/plantuml/releases  ->  đặt vào WebScanner\tools\plantuml.jar
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$jar = Join-Path $root "tools\plantuml.jar"
if (-not (Test-Path $jar)) { throw "Thiếu $jar - hãy tải plantuml.jar về thư mục tools." }
Get-ChildItem $PSScriptRoot -Filter *.puml | Where-Object { $_.Name -notlike "_*" } | ForEach-Object {
    java "-Dfile.encoding=UTF-8" -jar $jar -charset UTF-8 -tpng $_.FullName
}
