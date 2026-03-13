# frozen_string_literal: true
# FEATURE: Employee Directory
# Demonstrates OWASP A01:2021 – Broken Access Control (IDOR)
# and A03:2021 – Injection (SQL injection in search)
class EmployeeDirectoryController < ApplicationController
  skip_before_action :has_info

  # VULNERABILITY: Returns ALL users including admin users.
  # The search parameter is passed directly into a SQL LIKE clause (SQL injection)
  # Tutorial: https://github.com/OWASP/railsgoat/wiki/A1-SQL-Injection
  def index
    if params[:search].present?
      # VULNERABLE: String interpolation in SQL — enables SQL injection
      # e.g. search=') OR 1=1 --  reveals all records including hidden fields
      @employees = User.where(
        "first_name LIKE '%#{params[:search]}%' OR last_name LIKE '%#{params[:search]}%' OR email LIKE '%#{params[:search]}%'"
      ).where(admin: false)
    else
      @employees = User.where(admin: false)
    end

    respond_to do |format|
      format.html
      # VULNERABILITY: JSON endpoint leaks full user records including password hash
      # No field filtering — sensitive data exposure (A02)
      format.json { render json: @employees.as_json }
    end
  end

  # VULNERABILITY: Insecure Direct Object Reference — any user can view any profile
  # There is no check that the requested user_id belongs to the current user.
  # Tutorial: https://github.com/OWASP/railsgoat/wiki/A4-Insecure-Direct-Object-Reference
  def show
    @employee = User.find_by(id: params[:id])
    if @employee.nil?
      flash[:error] = "Employee not found."
      redirect_to employee_directory_index_path
    end
  end

  # VULNERABILITY: vCard export exposes full profile data including SSN from work_info
  # No authorization — attacker can enumerate and export all employee records.
  def vcard
    @employee = User.find_by(id: params[:id])
    if @employee
      # Builds a vCard with extra sensitive fields (SSN, DoB) that shouldn't be included
      vcard_data = build_vcard(@employee)
      send_data vcard_data,
                filename: "#{@employee.full_name.parameterize}.vcf",
                type: "text/vcard",
                disposition: "attachment"
    else
      redirect_to employee_directory_index_path
    end
  end

  private

  def build_vcard(employee)
    wi = employee.work_info
    lines = [
      "BEGIN:VCARD",
      "VERSION:3.0",
      "FN:#{employee.full_name}",
      "EMAIL:#{employee.email}",
      # VULNERABILITY: Includes SSN and DoB in vCard export — sensitive data exposure
      wi ? "X-SSN:#{wi.SSN}" : nil,
      wi ? "BDAY:#{wi.DoB}" : nil,
      wi ? "X-INCOME:#{wi.income}" : nil,
      "END:VCARD"
    ].compact
    lines.join("\r\n")
  end
end