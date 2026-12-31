-- Ejecutar en MySQL Workbench con una cuenta administradora.
-- Compatible con MySQL 8.0 o superior.
CREATE DATABASE IF NOT EXISTS inventario_mantenimiento
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_0900_ai_ci;

USE inventario_mantenimiento;

CREATE TABLE IF NOT EXISTS users (
  user_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT, -- se cambia a user_id
  username VARCHAR(100) NOT NULL,
  display_name VARCHAR(200) NOT NULL
  COMMENT 'Nombre completo mostrado en la interfaz y en los informes; no se usa para iniciar sesión', 
  password_hash VARCHAR(255) NOT NULL,
  role VARCHAR(20) NOT NULL DEFAULT 'operator', -- se cambia role a VARCHAR
  active TINYINT(1) NOT NULL DEFAULT 1,
  created_at VARCHAR(40) NOT NULL,

  -- SE AGREGA RESTICCION
  PRIMARY KEY (user_id),
UNIQUE KEY uq_users_username (username),
CONSTRAINT chk_users_role CHECK (role IN ('admin', 'operator', 'reader'))
) ENGINE=InnoDB;


-- se ajusta la tabla de sesiones
CREATE TABLE IF NOT EXISTS sessions (
  session_id CHAR(36) NOT NULL,
  user_id BIGINT UNSIGNED NOT NULL,
  refresh_version INT UNSIGNED NOT NULL DEFAULT 0,
  access_expires_at DATETIME(6) NOT NULL,
  refresh_expires_at DATETIME(6) NOT NULL,
  created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  last_used_at DATETIME(6) NULL,
  revoked_at DATETIME(6) NULL,
  PRIMARY KEY (session_id),
  KEY idx_sessions_user_id (user_id),
  CONSTRAINT fk_sessions_user FOREIGN KEY (user_id)
    REFERENCES users (user_id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- se ajusta assets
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
  acquired_on DATE NULL,
  warranty_until DATE NULL,
  software TEXT NULL,
  other_devices TEXT NULL,
  notes TEXT NULL,
  legacy_source_key VARCHAR(500) NULL,
  created_by BIGINT UNSIGNED NULL,
  updated_by BIGINT UNSIGNED NULL,
  created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
    ON UPDATE CURRENT_TIMESTAMP(6),

  PRIMARY KEY (id),
  UNIQUE KEY uq_assets_serial (serial),
  UNIQUE KEY uq_assets_legacy_source_key (legacy_source_key),
  KEY idx_assets_hostname (hostname),
  KEY idx_assets_status (status),

  CONSTRAINT chk_assets_status
    CHECK (status IN ('Activo', 'En mantenimiento', 'Baja')),
  CONSTRAINT fk_assets_created_by FOREIGN KEY (created_by)
    REFERENCES users (user_id) ON DELETE SET NULL,
  CONSTRAINT fk_assets_updated_by FOREIGN KEY (updated_by)
    REFERENCES users (user_id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- no se requiere mas foreign keys por el momento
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
    REFERENCES users (user_id) ON DELETE SET NULL
) ENGINE=InnoDB;

