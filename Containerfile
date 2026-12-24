ARG SPIRE_VERSION=1.17.0

FROM registry.access.redhat.com/ubi9/go-toolset:1.27  AS builder

USER 0
RUN dnf install -y krb5-devel && dnf clean all
USER 1001

# Layer cache just for go dependencies
COPY --chown=1001:0 go.mod go.sum ./
RUN go mod download

# Now add the source code and run the real build
COPY --chown=1001:0 common/ ./common/
COPY --chown=1001:0 server/ ./server/

RUN CGO_ENABLED=1 GOOS=linux go build -o krb5-server-nodeattestor ./server/nodeattestor/krb5

FROM ghcr.io/spiffe/spire-server:$SPIRE_VERSION AS spire

FROM registry.access.redhat.com/ubi9/ubi-minimal:latest

RUN microdnf install -y krb5-libs ca-certificates && \
    microdnf clean all && \
    rm -rf /var/cache/yum /etc/yum.repos.d/redhat.repo

COPY --from=spire /opt/spire/bin/spire-server /opt/spire/bin/spire-server
COPY --from=builder /opt/app-root/src/krb5-server-nodeattestor /opt/spire/plugins/krb5-server-nodeattestor

COPY --chmod=0644 <<'EOF' /opt/spire/conf/server/server.conf
server {
  trust_domain = "${TRUST_DOMAIN}"
  data_dir = "/opt/spire/data/server"
}

plugins {
  DataStore "sql" {
    plugin_data {
      database_type     = "sqlite3"
      connection_string = "/opt/spire/data/server/datastore.sqlite3"
    }
  }

  KeyManager "disk" {
    plugin_data {
      keys_path = "/opt/spire/data/server/keys.json"
    }
  }

  NodeAttestor "krb5" {
    plugin_cmd = "/opt/spire/plugins/krb5-server-nodeattestor"
    plugin_data {
      keytab_path = "${KRB5_KEYTAB_PATH}"
    }
  }
}
EOF

USER 1001

VOLUME /opt/spire/data 

EXPOSE 8081

ENV KRB5_KEYTAB_PATH=/opt/spire/conf/server/krb5_nodeattestor_user.keytab

ENTRYPOINT ["/opt/spire/bin/spire-server"]
CMD ["run", "-config", "/opt/spire/conf/server/server.conf", "-expandEnv"]
