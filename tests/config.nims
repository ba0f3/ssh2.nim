switch("path", "$projectDir/../src")

# macOS: libssh2 is dlopen()ed by bare filename at runtime. Brew installs
# it outside dyld's default search path (/opt/homebrew/lib on ARM,
# /usr/local/lib on Intel; /opt/local/lib for MacPorts), so embed those
# as rpaths -- verified to resolve bare dlopen names. Nonexistent dirs
# are ignored, so listing all three is safe on any Mac.
when defined(macosx):
  switch("passL", "-Wl,-rpath,/opt/homebrew/lib")
  switch("passL", "-Wl,-rpath,/usr/local/lib")
  switch("passL", "-Wl,-rpath,/opt/local/lib")