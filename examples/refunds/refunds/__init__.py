"""A small synthetic refunds-policy agent: the EITL reference target.

All data here is fake. The agent asks a model to classify a customer's message,
then a rules file decides. Invariants are checked over every category the model
could return, so they hold whatever the model says.
"""
