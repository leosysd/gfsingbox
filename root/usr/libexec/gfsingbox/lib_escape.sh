#!/bin/sh
json_escape() {
  lua -e '
    local s = io.read("*a") or ""
    s = s:gsub("\\", "\\\\")
    s = s:gsub("\"", "\\\"")
    s = s:gsub("\r", "")
    s = s:gsub("\n", "\\n")
    s = s:gsub("\t", "\\t")
    io.write(s)
  '
}
emit_str() {
  key="$1"
  val="$2"
  printf '"%s":"' "$key"
  printf '%s' "$val" | json_escape
  printf '"'
}
