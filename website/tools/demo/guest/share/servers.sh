# servers.sh [PREFIX]: start the servers that receive messages. PREFIX goes before the names of their logs.
# One OpenSSL server for each kind of connection. Bob listens on 944x and Alice on 954x.
cd /run/demo
serve() { port=$1; shift; openssl s_server -accept 127.0.0.1:$port -quiet "$@" < idle > $prefix$port.log 2>/dev/null & }
prefix=${1-}
for n in 4 5; do
  serve 9${n}43 -cert pq.crt -key pq.key -cert_chain ca.crt -tls1_3 -groups X25519MLKEM768:X25519
  serve 9${n}44 -cert ec.crt -key ec.key -tls1_2
  serve 9${n}45 -cert ec.crt -key ec.key -tls1_3 -groups X25519:P-256
  serve 9${n}46 -cert ec.crt -key ec.key -tls1_3 -groups X25519MLKEM768:X25519
  serve 9${n}47 -cert pqca.crt -key pqca.key -cert_chain ca.crt -tls1_2
done
for port in 2221 2231; do "$(command -v sshd)" -p $port -h $PWD/host -o ListenAddress=127.0.0.1 -o PidFile=none -o PasswordAuthentication=no; done
