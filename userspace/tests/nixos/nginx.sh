# nginx answers a request, and the time from the kernel's start until it did.
ms=$(cat /run/listening) || exit 1
echo "bench nixos_nginx_listening $ms ms" > /dev/console
exec 2>&1
answer=$(printf 'GET / HTTP/1.0\r\n\r\n' | { exec 3<>/dev/tcp/127.0.0.1/80; cat >&3; cat <&3; })
echo "$answer"
echo "$answer" | grep -q '^Server: nginx'
