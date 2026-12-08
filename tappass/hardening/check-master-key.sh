#!/bin/sh
# Usage: hardening/check-master-key.sh <base-url>   (reads MASTER_KEY from ~/projects/opensign/.env.prod; never prints it)
B="$1"; MK=$(grep '^MASTER_KEY=' ~/projects/opensign/.env.prod | cut -d= -f2-)
h=$(curl -s -H "X-Parse-Application-Id: opensign" -H "X-Parse-Master-Key: $MK" "$B/classes/_User?limit=0&count=1")
b=$(curl -s -X POST -H "Content-Type: text/plain" "$B/classes/_User" -d "{\"_method\":\"GET\",\"_ApplicationId\":\"opensign\",\"_MasterKey\":\"$MK\",\"limit\":0,\"count\":1}")
a=$(curl -s -u "opensign:javascriptKey=x&masterKey=$MK" "$B/classes/_User?limit=0&count=1")
echo "header form:     $h"; echo "body form:       $b"; echo "basic-auth form: $a"
