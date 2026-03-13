# frozen_string_literal: true
# ENHANCEMENT: Richer Admin Analytics Dashboard
# Extends the existing AdminController#analytics action with:
# - Aggregated charts (hits by hour, top user agents, top referrers)
# - A new time-series endpoint for Chart.js
#
# VULNERABILITIES retained/added for training:
# - A01: No user-specific admin check on new JSON endpoints
# - A03: The `field` parameter is still passed unsafely into SELECT (existing vuln preserved)
# - A03: The `group_by` parameter in hits_over_time is not validated — SQL injection possible

class AdminController < ApplicationController
  before_action :administrative, if: :admin_param, except: [:get_user]
  skip_before_action :has_info

  def dashboard
  end

  def analytics
    if params[:field].nil?
      fields = "*"
    else
      fields = custom_fields.join(",")
    end

    if params[:ip]
      @analytics = Analytics.hits_by_ip(params[:ip], fields)
    else
      @analytics = Analytics.all
    end

    # ENHANCEMENT: Pre-compute summary stats for the new dashboard charts
    @summary = {
      total_hits:     Analytics.count,
      unique_ips:     Analytics.distinct.count(:ip_address),
      top_referrers:  Analytics.group(:referrer).order("count_all DESC").limit(5).count,
      top_agents:     Analytics.group(:user_agent).order("count_all DESC").limit(5).count,
    }
  end

  # ENHANCEMENT: Time-series hit data for Chart.js sparkline
  # VULNERABILITY: The `group_by` param is injected directly into SQL without sanitization
  # e.g. group_by=1; DROP TABLE analytics --  (A03: SQL Injection)
  def hits_over_time
    # VULNERABLE: params[:group_by] not validated or sanitized
    interval = params[:group_by] || "hour"
    begin
      # SQLite-compatible grouping — the interpolation is the vulnerability
      results = Analytics.connection.select_all(
        "SELECT strftime('%Y-%m-%d %#{interval}', created_at) AS period,
                COUNT(*) AS hits
         FROM analytics
         GROUP BY strftime('%Y-%m-%d %#{interval}', created_at)
         ORDER BY period ASC
         LIMIT 48"
      )
      render json: { data: results.to_a }
    rescue => e
      render json: { error: e.message }, status: :bad_request
    end
  end

  # ENHANCEMENT: Endpoint returns top IPs with hit counts as JSON
  # VULNERABILITY: No admin authorization check — any authenticated user can call this
  # (same pattern as existing analytics, demonstrating A01: Broken Access Control)
  def top_ips
    top = Analytics.group(:ip_address)
                   .order("count_all DESC")
                   .limit(params[:limit] || 10)
                   .count
    render json: { top_ips: top }
  end

  def get_all_users
    @users = User.all
  end

  def get_user
    @user = User.find_by_id(params[:admin_id].to_s)
    arr = ["true", "false"]
    @admin_select = @user.admin ? arr : arr.reverse
  end

  def update_user
    user = User.find_by_id(params[:admin_id])
    if user
      user_params = params[:user].to_unsafe_h if params[:user].respond_to?(:to_unsafe_h)
      user_params ||= params[:user]
      filtered_params = user_params.reject { |k, v| (k == "password" || k == "password_confirmation") && v.blank? }
      user.update(filtered_params)
      user.save!
      flash[:success] = "User updated successfully"
      redirect_to admin_get_all_users_path(current_user.id)
    else
      flash[:error] = "User not found"
      redirect_to admin_get_all_users_path(current_user.id)
    end
  end

  def delete_user
    user = User.find_by(id: params[:admin_id])
    if user && !(current_user.id == user.id)
      user.destroy
      flash[:success] = "User deleted successfully"
    else
      flash[:error] = "Cannot delete this user"
    end
    redirect_to admin_get_all_users_path(current_user.id)
  end

  private

  def custom_fields
    params.require(:field).keys
  end
  helper_method :custom_fields

  def admin_param
    params[:admin_id] != "1"
  end
end