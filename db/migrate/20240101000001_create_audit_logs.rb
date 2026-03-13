# frozen_string_literal: true
class CreateAuditLogs < ActiveRecord::Migration[8.0]
  def change
    create_table :audit_logs do |t|
      t.string  :event_type,   null: false
      t.integer :user_id
      t.string  :ip_address
      t.text    :description
      t.string  :severity,     default: "info"  # info | warning | critical
      t.string  :target_type   # e.g. "User", "Pay", "WorkInfo"
      t.integer :target_id

      t.timestamps
    end

    add_index :audit_logs, :event_type
    add_index :audit_logs, :user_id
    add_index :audit_logs, :created_at
    add_index :audit_logs, :severity
  end
end