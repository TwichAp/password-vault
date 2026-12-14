@echo off
setlocal
chcp 65001 >nul
pushd "%~dp0" || exit /b 1
if not exist "build\libs\password-vault.jar" (
    echo Сначала соберите приложение командой gradlew.bat jar
    pause
    exit /b 1
)
java -jar "build\libs\password-vault.jar"
if errorlevel 1 (
    echo Для запуска требуется Java 21 или новее.
    pause
    exit /b 1
)
popd
