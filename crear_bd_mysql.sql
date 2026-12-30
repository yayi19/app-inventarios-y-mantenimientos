-- Ejecutar en MySQL Workbench con una cuenta administradora.
-- Compatible con MySQL 8.0 o superior.
CREATE DATABASE IF NOT EXISTS inventario_mantenimiento
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_0900_ai_ci;

USE inventario_mantenimiento;

CREATE TABLE IF NOT EXISTS users (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT, -- los ids, tratar de tener nombres identificativos, sino todas las tablas se van a llamar id
  username VARCHAR(100) NOT NULL,
  display_name VARCHAR(200) NOT NULL, -- identificar como se va a usar, esto es ambiguo, naturalmente hay dos formas de usar este campo
  -- password_salt solo se conserva para autenticar hashes PBKDF2 antiguos.
  -- Las cuentas nuevas guardan el salt dentro del hash bcrypt y dejan este campo NULL.
  password_salt VARCHAR(64) NULL, -- esto no es necesario realmente, preferiblemente eliminar
  password_hash VARCHAR(255) NOT NULL,
  role ENUM('admin', 'operator', 'reader') NOT NULL DEFAULT 'operator', -- esto no es recomendable, un enum queda muy corto
  active TINYINT(1) NOT NULL DEFAULT 1,
  created_at VARCHAR(40) NOT NULL,

  -- bien porque se tiene quien lo creo, pero es recomendable tambien tener cuando se creo para tener mejor aditoria
  PRIMARY KEY (id),
  UNIQUE KEY uq_users_username (username)
) ENGINE=InnoDB;


-- ojo con esta tabla, toca saber que va hacer (Si es para validar la sesion esta mal, si es para el refresh token toca ajustar la)
CREATE TABLE IF NOT EXISTS sessions (
  token_hash CHAR(64) NOT NULL,
  user_id BIGINT UNSIGNED NOT NULL,
  expires_at VARCHAR(40) NOT NULL,
  PRIMARY KEY (token_hash),
  CONSTRAINT fk_sessions_user FOREIGN KEY (user_id)
    REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- toca validarla correctamente
CREATE TABLE IF NOT EXISTS assets (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  asset_code VARCHAR(200) NULL,
  asset_type VARCHAR(200) NOT NULL,
  brand VARCHAR(200) NULL,
  model VARCHAR(200) NULL,
  processor VARCHAR(500) NULL,
  ram VARCHAR(200) NULL,
  ram_type VARCHAR(100) NULL,
  storage VARCHAR(300) NULL,
  operating_system VARCHAR(300) NULL,
  hostname VARCHAR(200) NULL,
  serial VARCHAR(200) NULL,
  monitor_model VARCHAR(200) NULL,
  monitor_serial VARCHAR(200) NULL,
  monitor_asset_code VARCHAR(200) NULL,
  tower VARCHAR(100) NULL,
  floor VARCHAR(100) NULL,
  area VARCHAR(200) NULL,
  physical_location VARCHAR(300) NULL,
  assigned_to VARCHAR(200) NULL,
  status VARCHAR(40) NOT NULL DEFAULT 'Activo',
  acquired_on VARCHAR(40) NULL,
  warranty_until VARCHAR(40) NULL,
  software TEXT NULL,
  other_devices TEXT NULL,
  notes TEXT NULL,
  legacy_source_key VARCHAR(500) NULL,
  created_by BIGINT UNSIGNED NULL,
  updated_by BIGINT UNSIGNED NULL,
  created_at VARCHAR(40) NOT NULL,
  updated_at VARCHAR(40) NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_assets_serial (serial),
  UNIQUE KEY uq_assets_legacy_source_key (legacy_source_key),
  KEY idx_assets_hostname (hostname),
  KEY idx_assets_status (status),
  CONSTRAINT fk_assets_created_by FOREIGN KEY (created_by)
    REFERENCES users (id) ON DELETE SET NULL,
  CONSTRAINT fk_assets_updated_by FOREIGN KEY (updated_by)
    REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- validar si requiere mas foreign keys
CREATE TABLE IF NOT EXISTS maintenance (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  asset_id BIGINT UNSIGNED NOT NULL,
  maintenance_date VARCHAR(40) NULL,
  maintenance_type VARCHAR(100) NOT NULL,
  requester VARCHAR(200) NULL,
  technician VARCHAR(200) NOT NULL,
  intake_checks TEXT NULL,
  diagnosis TEXT NULL,
  work_performed TEXT NOT NULL,
  final_checks TEXT NULL,
  recommendations TEXT NULL,
  observations TEXT NULL,
  source_key VARCHAR(500) NULL,
  entered_by BIGINT UNSIGNED NULL,
  created_at VARCHAR(40) NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_maintenance_source_key (source_key),
  KEY idx_maintenance_date (maintenance_date),
  KEY idx_maintenance_asset (asset_id),
  CONSTRAINT fk_maintenance_asset FOREIGN KEY (asset_id)
    REFERENCES assets (id) ON DELETE RESTRICT,
  CONSTRAINT fk_maintenance_entered_by FOREIGN KEY (entered_by)
    REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB;

