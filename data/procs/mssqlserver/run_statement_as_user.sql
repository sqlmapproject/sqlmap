SELECT * FROM OPENROWSET('SQLOLEDB','';'%USER%';'%PASSWORD%','SET FMTONLY OFF SELECT 1 AS a;WHILE @@TRANCOUNT>0 COMMIT;%STATEMENT%')
# NOTE: first (dummy) result set is mandatory since SQL Server 2012 ("The metadata could not be determined"), while the statement itself runs inside of a transaction being rolled back
# SELECT * FROM OPENROWSET('SQLNCLI', 'server=(local);trusted_connection=yes','SET FMTONLY OFF SELECT 1;%STATEMENT%')
# SELECT * FROM OPENROWSET('SQLOLEDB','Network=DBMSSOCN;Address=;uid=%USER%;pwd=%PASSWORD%','SET FMTONLY OFF %STATEMENT%')
