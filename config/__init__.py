import pymysql

# 1. Expose mysqlclient-compatible version_info for Django 6 + PyMySQL
pymysql.version_info = (2, 2, 1, "final", 0)
pymysql.install_as_MySQLdb()

# 2. XAMPP ships with MariaDB 10.4.x; allow Django 6.x to connect cleanly
from django.db.backends.mysql.base import DatabaseWrapper
from django.db.backends.mysql.features import DatabaseFeatures

DatabaseWrapper.check_database_version_supported = lambda self: None
DatabaseFeatures.can_return_columns_from_insert = False
DatabaseFeatures.can_return_rows_from_bulk_insert = False
# MariaDB 10.4 (XAMPP) does not support native UUID column type (introduced in 10.7); use char(32).
DatabaseFeatures.has_native_uuid_field = False
