#!/bin/bash
# Example program: sets up a small application the way an installer would.
# Run it under the tracer as root, e.g.
#   sudo logfudge trace -o myapp.json -- bash examples/setup_myapp.sh
set -e
owner=${SUDO_USER:-$(id -un)}

echo "creating /opt/myapp"
mkdir -p /opt/myapp/data /opt/myapp/config

# written to /tmp first and moved into place, like most installers do
cat > /tmp/myapp_config.ini <<CONF
[database]
host=localhost
port=5432
name=myapp_db

[logging]
level=INFO
file=/var/log/myapp.log

[app]
version=1.0.0
created=$(date -Is)
CONF
mv /tmp/myapp_config.ini /opt/myapp/config/app.ini

chown -R "$owner:" /opt/myapp
chmod 755 /opt/myapp
chmod 640 /opt/myapp/config/app.ini

echo "sample_data_$(date +%s)" > /opt/myapp/data/sample.txt
ln -sfn /opt/myapp/config/app.ini /opt/myapp/current.ini

echo "$(date -Is) myapp setup run by $owner" >> /var/log/myapp_setup.log
logger -t myapp "setup completed"
echo "done"
