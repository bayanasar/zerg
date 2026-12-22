# database NAME PASSWORD: the role and the database NAME, made if they are
# not there; the role's password is set to this one every time.
set -eu
ask() { psql --no-psqlrc --quiet --username postgres --set=ON_ERROR_STOP=1 "$@"; }
database() {
	# Not as an argument: those are every user's of the machine to read.
	export ZERG_PASSWORD="$2"
	ask --dbname postgres --set=name="$1" <<'SQL'
\getenv password ZERG_PASSWORD
-- One that fails would be in the log otherwise, and with it the password.
SET log_min_error_statement = panic;
SELECT format('CREATE ROLE %I LOGIN', :'name')
	WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = :'name') \gexec
ALTER ROLE :"name" PASSWORD :'password';
SELECT format('CREATE DATABASE %I OWNER %I', :'name', :'name')
	WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = :'name') \gexec
SQL
}
