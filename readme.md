1. brew install git python cmake ninja go qemu
2. python3 -m venv venv
	- pip install west
	- west init -m https://github.com/zephyrproject-rtos/zephyr
	- pip install --upgrade west && west update

5. pip install -r zephyr/scripts/requirements.txt 
6. west zephyr-export 
7. cd zephyr
	- west sdk install
	- cd ..

8. export QEMU_BIN_PATH="$(brew --prefix qemu)/bin"
9. west build -p always \
  -d build/smp-svr-qemu-udp \
  -b qemu_x86 \
  zephyr/samples/subsys/mgmt/mcumgr/smp_svr \
  -- \
  -DEXTRA_CONF_FILE="udp.conf;qemu-network.conf"
10. west build -d build/smp-svr-qemu-udp -t run

https://ipxe.org

10. go version
	- go install github.com/apache/mynewt-mcumgr-cli/mcumgr@latest
	- export PATH="$(go env GOPATH)/bin:$PATH"
11. mcumgr version

https://docs.zephyrproject.org/latest/services/device_mgmt/mcumgr.html

12. mcumgr --conntype udp \
  --connstring '[127.0.0.1]:1616' \
  echo hello
