-- Sealing grows twofactor.data by about a third; TEXT holds only 65,535 bytes.
ALTER TABLE twofactor MODIFY data MEDIUMTEXT NOT NULL;
