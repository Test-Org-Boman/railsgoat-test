# frozen_string_literal: true
# ENHANCEMENT: Threaded Message Replies
# Extends the existing MessagesController with reply and thread support.
#
# INTENTIONAL VULNERABILITIES retained/added for training:
# - A01: Missing authorization — users can reply to messages they didn't receive
# - A03: XSS — reply body is rendered with html_safe in the view (carried from original)
# - A01: IDOR — thread_for endpoint exposes messages by ID without ownership check

class MessagesController < ApplicationController

  def index
    @messages = current_user.messages
    @message = Message.new
    sleep(3)
  end

  def show
    # VULNERABILITY: No check that this message belongs to current_user (IDOR)
    @message = Message.where(id: params[:id]).first
    # Load the thread — all messages in this conversation
    if @message
      @thread = Message.where(
        "(creator_id = ? AND receiver_id = ?) OR (creator_id = ? AND receiver_id = ?)",
        @message.creator_id, @message.receiver_id,
        @message.receiver_id, @message.creator_id
      ).order(:created_at)
    end
  end

  def destroy
    message = Message.where(id: params[:id]).first

    if message.destroy
      flash[:success] = "Your message has been deleted."
      redirect_to user_messages_path(user_id: current_user.id)
    else
      flash[:error] = "Could not delete message."
    end
  end

  def create
    if Message.create(message_params)
      respond_to do |format|
        format.html { redirect_to user_messages_path(user_id: current_user.id) }
        format.json { render json: {msg: "success"} }
      end
    else
      respond_to do |format|
        format.html { redirect_to user_messages_path }
        format.json { render json: {msg: "failure"} }
      end
    end
  end

  # ENHANCEMENT: Reply to a specific message
  # VULNERABILITY: No check that the original message was received by current_user
  # An attacker can POST to reply on any message_id they discover (IDOR / A01)
  def reply
    original = Message.find_by(id: params[:id])
    unless original
      render json: { msg: "failure", error: "Message not found" } and return
    end

    # VULNERABILITY: reply_body not sanitized — XSS possible when rendered with html_safe
    reply_msg = Message.new(
      creator_id:  current_user.id,
      receiver_id: original.creator_id,
      message:     params[:reply_body],  # VULNERABLE: raw user input stored
      read:        false
    )

    if reply_msg.save
      respond_to do |format|
        format.json { render json: { msg: "success", message_id: reply_msg.id } }
        format.html { redirect_to user_message_path(id: original.id) }
      end
    else
      respond_to do |format|
        format.json { render json: { msg: "failure" } }
        format.html { redirect_to user_messages_path(user_id: current_user.id) }
      end
    end
  end

  # ENHANCEMENT: Mark a message as read
  # VULNERABILITY: No ownership check — any user can mark any message as read (IDOR)
  def mark_read
    message = Message.find_by(id: params[:id])
    if message
      message.update(read: true)
      render json: { msg: "success" }
    else
      render json: { msg: "failure" }, status: :not_found
    end
  end

  # ENHANCEMENT: Conversation thread view (all messages between two users)
  # VULNERABILITY: No auth check — thread_for exposes message history between ANY two users
  def thread_for
    user_a = params[:user_a].to_i
    user_b = params[:user_b].to_i

    # VULNERABLE: No check that current_user is user_a or user_b
    @thread_messages = Message.where(
      "(creator_id = ? AND receiver_id = ?) OR (creator_id = ? AND receiver_id = ?)",
      user_a, user_b, user_b, user_a
    ).order(:created_at)

    respond_to do |format|
      format.json { render json: @thread_messages.as_json }
      format.html { render :thread }
    end
  end

  private

  def message_params
    params.require(:message).permit(:creator_id, :message, :read, :receiver_id)
  end
end