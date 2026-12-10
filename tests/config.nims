switch("path", "$projectDir/../src")

# macOS libssh2 rpaths now live at package level (src/ssh2.nim), so every
# downstream consumer gets them and `ld` does not see them twice.